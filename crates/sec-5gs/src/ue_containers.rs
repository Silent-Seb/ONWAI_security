//! The SOR transparent container (TS 24.501 9.11.3.51) and the UE parameters update transparent container (9.11.3.53A) as octet
//! strings, on top of the protection roles of [`crate::sor_upu`].
//!
//! Both are type 6 information elements: an IEI (it depends on the message that carries them, so the caller supplies it), a two-octet
//! length and the contents. The contents start with a header octet and, in the network-to-UE direction, continue with the 16-octet
//! SoR-MAC-IAUSF / UPU-MAC-IAUSF, the two-octet CounterSOR / CounterUPU and the data; in the UE-to-network direction (the
//! acknowledgement) they are the header octet and the 16-octet SoR-MAC-IUE / UPU-MAC-IUE. The MACs and the counters are those of
//! TS 33.501 6.14, 6.15 and Annex A.17 to A.20.
//!
//! What is parsed and what is not:
//!
//! * the **headers** (data type, list indication, list type, acknowledgement, additional parameters, ME support bits, re-registration)
//!   are decoded; the raw octet is kept because the SoR-MAC covers it, so a header with spare bits set still verifies;
//! * the **SOR data** after octet 22 is kept as octets (the MAC covers it as it is): a secured packet (TS 31.115), a PLMN ID and access
//!   technology list (checked to be a multiple of 5 octets, at most 16 entries), and the additional parameters of figure 9.11.3.51.2A and
//!   the following: [`SorDl::plmn_list`] and [`SorDl::additional`] decode them on request (see [`crate::sor_additional`]), the
//!   constructors check only the length-prefixed list and the presence of octet `o`;
//! * the **UE parameters update list** is parsed into data sets (type, two-octet length, value); the values are kept as octets.
//!
//! Spare bits are accepted on receipt (they are "spare", set to 0 by the sender).

use subtle::ConstantTimeEq;

use crate::{
    Error,
    annex_a::{sor_mac_iausf, sor_mac_iue, upu_mac_iausf, upu_mac_iue},
    keys::{Kausf, SorMacIausf, SorMacIue, UpuMacIausf, UpuMacIue},
    sor_additional::SorAdditional,
    sor_upu::{Protected, SorAusf, SorUe, UpuAusf, UpuUe},
};

const MAC: usize = 16;

/// The list type of an SOR header (octet 4, bit 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListType {
    /// 0: the list is a secured packet (TS 31.115).
    SecuredPacket,
    /// 1: a "PLMN ID and access technology list".
    PlmnList,
}

/// The SOR header of a network-to-UE container (SOR data type 0): octet 4 of figure 9.11.3.51.5.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SorHeaderDl(u8);

impl SorHeaderDl {
    /// Builds the header: bit 1 data type 0, bit 2 list indication, bit 3 list type, bit 4 ACK, bit 5 additional parameters.
    /// Additional parameters need list type 1 (NOTE 3 of table 9.11.3.51.1).
    pub fn new(
        list_indication: bool,
        list_type: ListType,
        ack_requested: bool,
        additional_parameters: bool,
    ) -> Result<Self, Error> {
        if additional_parameters && list_type != ListType::PlmnList {
            return Err(Error::InvalidParameter(
                "additional parameters need list type 1",
            ));
        }
        Ok(Self(
            u8::from(list_indication) << 1
                | u8::from(list_type == ListType::PlmnList) << 2
                | u8::from(ack_requested) << 3
                | u8::from(additional_parameters) << 4,
        ))
    }

    /// From the octet; the SOR data type (bit 1) must be 0.
    pub fn from_octet(octet: u8) -> Result<Self, Error> {
        if octet & 1 != 0 {
            return Err(Error::Malformed("SOR header: data type is not 0"));
        }
        Ok(Self(octet))
    }

    /// The octet as sent (and as covered by the MAC).
    pub fn octet(self) -> u8 {
        self.0
    }

    /// List indication: a list of preferred PLMN/access technology combinations is provided (meaningful for list type 1).
    pub fn list_indication(self) -> bool {
        self.0 & 0x02 != 0
    }

    /// The list type.
    pub fn list_type(self) -> ListType {
        if self.0 & 0x04 != 0 {
            ListType::PlmnList
        } else {
            ListType::SecuredPacket
        }
    }

    /// The UE is asked to acknowledge.
    pub fn ack_requested(self) -> bool {
        self.0 & 0x08 != 0
    }

    /// Additional parameters (octet `o` and what it announces) follow the list.
    pub fn additional_parameters(self) -> bool {
        self.0 & 0x10 != 0
    }
}

/// A network-to-UE SOR transparent container (SOR data type 0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SorDl {
    /// The SOR header.
    pub header: SorHeaderDl,
    /// SoR-MAC-IAUSF.
    pub mac: SorMacIausf,
    /// CounterSOR.
    pub counter: u16,
    /// The octets beyond octet 22; `None` when there are none (list type 1 without list and without additional parameters).
    pub data: Option<Vec<u8>>,
}

fn check_sor_data(header: SorHeaderDl, data: Option<&[u8]>) -> Result<(), Error> {
    match (header.list_type(), header.additional_parameters()) {
        (ListType::SecuredPacket, _) => Ok(()),
        (ListType::PlmnList, false) => match (header.list_indication(), data) {
            (false, None) => Ok(()),
            (true, Some(l)) if plmn_list_ok(l) => Ok(()),
            (false, Some(_)) => Err(Error::Malformed(
                "SOR: data present although no list is indicated",
            )),
            _ => Err(Error::Malformed(
                "SOR: the PLMN ID and access technology list is missing or not a multiple of 5 octets",
            )),
        },
        (ListType::PlmnList, true) => {
            let d = data.ok_or(Error::Malformed("SOR: additional parameters missing"))?;
            let rest = if header.list_indication() {
                // length of the list, the list, then octet o
                let (&len, rest) = d
                    .split_first()
                    .ok_or(Error::Malformed("SOR: list length missing"))?;
                let len = usize::from(len);
                if rest.len() < len || !plmn_list_ok(&rest[..len]) {
                    return Err(Error::Malformed(
                        "SOR: bad PLMN ID and access technology list",
                    ));
                }
                &rest[len..]
            } else {
                d
            };
            if rest.is_empty() {
                return Err(Error::Malformed(
                    "SOR: octet o (additional parameters) missing",
                ));
            }
            Ok(())
        }
    }
}

/// At most 16 entries of PLMN ID (3 octets) and access technology identifier (2 octets).
fn plmn_list_ok(l: &[u8]) -> bool {
    l.len().is_multiple_of(5) && l.len() <= 16 * 5
}

impl SorDl {
    /// The AUSF side: takes the next CounterSoR, computes SoR-MAC-IAUSF (A.17) and returns the container together with the
    /// expected SoR-XMAC-IUE (when the header asks for an acknowledgement).
    pub fn protect(
        ausf: &mut SorAusf,
        header: SorHeaderDl,
        data: Option<Vec<u8>>,
    ) -> Result<(Self, Option<SorMacIue>), Error> {
        check_sor_data(header, data.as_deref())?;
        let Protected {
            counter,
            mac,
            expected_ack,
        } = ausf.protect(&[header.octet()], data.as_deref(), header.ack_requested())?;
        Ok((
            Self {
                header,
                mac,
                counter,
                data,
            },
            expected_ack,
        ))
    }

    /// The same with an explicit CounterSOR and no state (for tools that reproduce a given message): SoR-MAC-IAUSF and the expected
    /// SoR-XMAC-IUE (A.17, A.18).
    pub fn build(
        kausf: &Kausf,
        header: SorHeaderDl,
        counter: u16,
        data: Option<Vec<u8>>,
    ) -> Result<(Self, SorMacIue), Error> {
        check_sor_data(header, data.as_deref())?;
        let mac = sor_mac_iausf(kausf, &[header.octet()], counter, data.as_deref());
        Ok((
            Self {
                header,
                mac,
                counter,
                data,
            },
            sor_mac_iue(kausf, counter),
        ))
    }

    /// The contents of the IE (octets 4 to the end).
    pub fn contents(&self) -> Vec<u8> {
        let mut v = vec![self.header.octet()];
        v.extend_from_slice(self.mac.as_bytes());
        v.extend_from_slice(&self.counter.to_be_bytes());
        if let Some(d) = &self.data {
            v.extend_from_slice(d);
        }
        v
    }

    /// The whole IE: the IEI, the two-octet length and the contents. Pass `None` when the container is carried without an IEI
    /// (as a V-type element).
    pub fn to_ie(&self, iei: Option<u8>) -> Result<Vec<u8>, Error> {
        wrap(iei, &self.contents())
    }

    /// Parses the contents (octets 4 and on).
    pub fn parse_contents(c: &[u8]) -> Result<Self, Error> {
        if c.len() < 1 + MAC + 2 {
            return Err(Error::Malformed("SOR container shorter than 22 octets"));
        }
        let header = SorHeaderDl::from_octet(c[0])?;
        let mac = SorMacIausf(c[1..1 + MAC].try_into().expect("16 octets"));
        let counter = u16::from_be_bytes([c[1 + MAC], c[2 + MAC]]);
        let rest = &c[3 + MAC..];
        let data = (!rest.is_empty()).then(|| rest.to_vec());
        check_sor_data(header, data.as_deref())?;
        Ok(Self {
            header,
            mac,
            counter,
            data,
        })
    }

    /// Parses a whole IE (`iei` as in [`SorDl::to_ie`]).
    pub fn parse_ie(ie: &[u8], iei: Option<u8>) -> Result<Self, Error> {
        Self::parse_contents(unwrap_ie(ie, iei)?)
    }

    /// The PLMN ID and access technology list as `(PLMN ID, access technology identifier)` pairs, still in the coding of TS 31.102
    /// 4.2.5 (3 and 2 octets). `None` when the container has no such list (a secured packet, or no list indicated).
    pub fn plmn_list(&self) -> Option<Vec<([u8; 3], [u8; 2])>> {
        if self.header.list_type() != ListType::PlmnList || !self.header.list_indication() {
            return None;
        }
        let d = self.data.as_deref()?;
        let l = if self.header.additional_parameters() {
            let (&len, rest) = d.split_first()?;
            rest.get(..usize::from(len))?
        } else {
            d
        };
        Some(
            l.as_chunks::<5>()
                .0
                .iter()
                .map(|c| ([c[0], c[1], c[2]], [c[3], c[4]]))
                .collect(),
        )
    }

    /// The additional parameters (octet `o` and the SOR-CMCI, SOR-SNPN-SI and SOR-SNPN-SI-LS fields), `None` when the header's AP
    /// bit is 0.
    ///
    /// # Errors
    /// [`Error::Malformed`] as [`SorAdditional::parse`].
    pub fn additional(&self) -> Result<Option<SorAdditional>, Error> {
        if !self.header.additional_parameters() {
            return Ok(None);
        }
        let d = self
            .data
            .as_deref()
            .ok_or(Error::Malformed("SOR: additional parameters missing"))?;
        let rest = if self.header.list_indication() {
            let (&len, rest) = d
                .split_first()
                .ok_or(Error::Malformed("SOR: list length missing"))?;
            rest.get(usize::from(len)..)
                .ok_or(Error::Malformed("SOR: list longer than the data"))?
        } else {
            d
        };
        SorAdditional::parse(rest).map(Some)
    }

    /// The UE side: freshness of CounterSOR and SoR-MAC-IAUSF (A.17); on success stores the counter and returns the SoR-MAC-IUE of
    /// the acknowledgement (sent when the header asked for one).
    pub fn verify(&self, ue: &mut SorUe) -> Result<SorMacIue, Error> {
        ue.verify(
            &[self.header.octet()],
            self.data.as_deref(),
            self.counter,
            &self.mac,
        )
    }
}

/// The SOR header of a UE-to-network container (SOR data type 1, figure 9.11.3.51.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SorHeaderUl(u8);

impl SorHeaderUl {
    /// Bit 1 data type 1; bit 2 MSSI (ME supports SOR-CMCI), bit 3 MSSNPNSI (SOR-SNPN-SI), bit 4 MSSNPNSILS (SOR-SNPN-SI-LS).
    /// SOR-SNPN-SI-LS support implies SOR-SNPN-SI support (NOTE 3 of table 9.11.3.51.1).
    pub fn new(sor_cmci: bool, sor_snpn_si: bool, sor_snpn_si_ls: bool) -> Result<Self, Error> {
        if sor_snpn_si_ls && !sor_snpn_si {
            return Err(Error::InvalidParameter(
                "SOR-SNPN-SI-LS support implies SOR-SNPN-SI support",
            ));
        }
        Ok(Self(
            1 | u8::from(sor_cmci) << 1
                | u8::from(sor_snpn_si) << 2
                | u8::from(sor_snpn_si_ls) << 3,
        ))
    }

    /// From the octet; the SOR data type (bit 1) must be 1.
    pub fn from_octet(octet: u8) -> Result<Self, Error> {
        if octet & 1 != 1 {
            return Err(Error::Malformed("SOR header: data type is not 1"));
        }
        Ok(Self(octet))
    }

    /// The octet as sent.
    pub fn octet(self) -> u8 {
        self.0
    }

    /// The ME supports SOR-CMCI.
    pub fn sor_cmci(self) -> bool {
        self.0 & 0x02 != 0
    }

    /// The ME supports SOR-SNPN-SI.
    pub fn sor_snpn_si(self) -> bool {
        self.0 & 0x04 != 0
    }

    /// The ME supports SOR-SNPN-SI-LS.
    pub fn sor_snpn_si_ls(self) -> bool {
        self.0 & 0x08 != 0
    }
}

/// A UE-to-network SOR transparent container (SOR data type 1): the acknowledgement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SorUl {
    /// The SOR header.
    pub header: SorHeaderUl,
    /// SoR-MAC-IUE.
    pub mac: SorMacIue,
}

impl SorUl {
    /// The UE side: the acknowledgement for a verified [`SorDl`].
    pub fn new(header: SorHeaderUl, mac: SorMacIue) -> Self {
        Self { header, mac }
    }

    /// The contents: the header octet and the 16-octet MAC.
    pub fn contents(&self) -> Vec<u8> {
        let mut v = vec![self.header.octet()];
        v.extend_from_slice(self.mac.as_bytes());
        v
    }

    /// The whole IE.
    pub fn to_ie(&self, iei: Option<u8>) -> Result<Vec<u8>, Error> {
        wrap(iei, &self.contents())
    }

    /// Parses the contents (exactly 17 octets).
    pub fn parse_contents(c: &[u8]) -> Result<Self, Error> {
        if c.len() != 1 + MAC {
            return Err(Error::Malformed(
                "SOR acknowledgement is not 17 octets of contents",
            ));
        }
        Ok(Self {
            header: SorHeaderUl::from_octet(c[0])?,
            mac: SorMacIue(c[1..].try_into().expect("16 octets")),
        })
    }

    /// Parses a whole IE.
    pub fn parse_ie(ie: &[u8], iei: Option<u8>) -> Result<Self, Error> {
        Self::parse_contents(unwrap_ie(ie, iei)?)
    }

    /// The UDM's check against the expected SoR-XMAC-IUE (constant time).
    #[must_use = "a false result means the acknowledgement MAC is wrong; ignoring it skips the check"]
    pub fn matches(&self, expected: &SorMacIue) -> bool {
        bool::from(self.mac.as_bytes().ct_eq(expected.as_bytes()))
    }
}

/// The UE parameters update header of a network-to-UE container (UPU data type 0, figure 9.11.3.53A.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpuHeaderDl(u8);

impl UpuHeaderDl {
    /// Bit 1 data type 0, bit 2 ACK, bit 3 REG (re-registration requested).
    pub fn new(ack_requested: bool, reregistration: bool) -> Self {
        Self(u8::from(ack_requested) << 1 | u8::from(reregistration) << 2)
    }

    /// From the octet; the UPU data type (bit 1) must be 0.
    pub fn from_octet(octet: u8) -> Result<Self, Error> {
        if octet & 1 != 0 {
            return Err(Error::Malformed("UPU header: data type is not 0"));
        }
        Ok(Self(octet))
    }

    /// The octet as sent.
    pub fn octet(self) -> u8 {
        self.0
    }

    /// The UE is asked to acknowledge.
    pub fn ack_requested(self) -> bool {
        self.0 & 0x02 != 0
    }

    /// The UE is asked to re-register.
    pub fn reregistration(self) -> bool {
        self.0 & 0x04 != 0
    }
}

/// One UE parameters update data set of the list (figure 9.11.3.53A.2): the type, and the value as octets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataSet {
    /// The data set type, 4 bits: 1 routing indicator update data, 2 default configured NSSAI, 3 disaster roaming information,
    /// 4 ME routing indicator update data, 5 protected UE parameters update header information (table 9.11.3.53A.1). Other values
    /// are reserved and are carried through unchanged.
    pub ty: u8,
    /// The value (secured packet, NSSAI value part, a flag octet, routing indicator digits, ...).
    pub value: Vec<u8>,
}

/// Encodes the UE parameters update list (octets 23 and on): per data set the type octet, a two-octet length and the value.
pub fn encode_data_sets(sets: &[DataSet]) -> Result<Vec<u8>, Error> {
    let mut v = Vec::new();
    for s in sets {
        if s.ty > 0x0F {
            return Err(Error::InvalidParameter("data set type is 4 bits"));
        }
        let len = u16::try_from(s.value.len())
            .map_err(|_| Error::InvalidParameter("data set longer than 65535 octets"))?;
        v.push(s.ty);
        v.extend_from_slice(&len.to_be_bytes());
        v.extend_from_slice(&s.value);
    }
    Ok(v)
}

/// Parses the UE parameters update list; the whole input must be consumed.
pub fn parse_data_sets(mut d: &[u8]) -> Result<Vec<DataSet>, Error> {
    let mut out = Vec::new();
    while !d.is_empty() {
        if d.len() < 3 {
            return Err(Error::Malformed("UE parameters update data set truncated"));
        }
        let len = usize::from(u16::from_be_bytes([d[1], d[2]]));
        if d.len() < 3 + len {
            return Err(Error::Malformed("UE parameters update data set truncated"));
        }
        out.push(DataSet {
            ty: d[0] & 0x0F,
            value: d[3..3 + len].to_vec(),
        });
        d = &d[3 + len..];
    }
    Ok(out)
}

/// A network-to-UE UE parameters update transparent container (UPU data type 0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpuDl {
    /// The UE parameters update header.
    pub header: UpuHeaderDl,
    /// UPU-MAC-IAUSF.
    pub mac: UpuMacIausf,
    /// CounterUPU.
    pub counter: u16,
    /// The UE parameters update list (octets 23 and on), as octets: the MAC covers exactly these.
    pub list: Vec<u8>,
}

impl UpuDl {
    /// The AUSF side: takes the next CounterUPU, computes UPU-MAC-IAUSF (A.19) over the encoded list.
    pub fn protect(
        ausf: &mut UpuAusf,
        header: UpuHeaderDl,
        sets: &[DataSet],
    ) -> Result<(Self, Option<UpuMacIue>), Error> {
        let list = encode_data_sets(sets)?;
        let Protected {
            counter,
            mac,
            expected_ack,
        } = ausf.protect(&list, header.ack_requested())?;
        Ok((
            Self {
                header,
                mac,
                counter,
                list,
            },
            expected_ack,
        ))
    }

    /// The same with an explicit CounterUPU and no state: UPU-MAC-IAUSF and the expected UPU-XMAC-IUE (A.19, A.20).
    pub fn build(
        kausf: &Kausf,
        header: UpuHeaderDl,
        counter: u16,
        sets: &[DataSet],
    ) -> Result<(Self, UpuMacIue), Error> {
        let list = encode_data_sets(sets)?;
        Ok((
            Self {
                header,
                mac: upu_mac_iausf(kausf, &list, counter),
                counter,
                list,
            },
            upu_mac_iue(kausf, counter),
        ))
    }

    /// The data sets of the list.
    pub fn data_sets(&self) -> Result<Vec<DataSet>, Error> {
        parse_data_sets(&self.list)
    }

    /// The contents (octets 4 and on).
    pub fn contents(&self) -> Vec<u8> {
        let mut v = vec![self.header.octet()];
        v.extend_from_slice(self.mac.as_bytes());
        v.extend_from_slice(&self.counter.to_be_bytes());
        v.extend_from_slice(&self.list);
        v
    }

    /// The whole IE.
    pub fn to_ie(&self, iei: Option<u8>) -> Result<Vec<u8>, Error> {
        wrap(iei, &self.contents())
    }

    /// Parses the contents; the list must consist of whole data sets.
    pub fn parse_contents(c: &[u8]) -> Result<Self, Error> {
        if c.len() < 1 + MAC + 2 {
            return Err(Error::Malformed("UPU container shorter than 22 octets"));
        }
        let this = Self {
            header: UpuHeaderDl::from_octet(c[0])?,
            mac: UpuMacIausf(c[1..1 + MAC].try_into().expect("16 octets")),
            counter: u16::from_be_bytes([c[1 + MAC], c[2 + MAC]]),
            list: c[3 + MAC..].to_vec(),
        };
        this.data_sets()?;
        Ok(this)
    }

    /// Parses a whole IE.
    pub fn parse_ie(ie: &[u8], iei: Option<u8>) -> Result<Self, Error> {
        Self::parse_contents(unwrap_ie(ie, iei)?)
    }

    /// The UE side: freshness of CounterUPU and UPU-MAC-IAUSF (A.19); returns the UPU-MAC-IUE of the acknowledgement.
    pub fn verify(&self, ue: &mut UpuUe) -> Result<UpuMacIue, Error> {
        ue.verify(&self.list, self.counter, &self.mac)
    }
}

/// A UE-to-network UE parameters update transparent container (UPU data type 1): the acknowledgement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpuUl {
    /// Bit 2 of the header octet: UE parameters update header protection (UHP) supported.
    pub header_protection: bool,
    /// UPU-MAC-IUE.
    pub mac: UpuMacIue,
}

impl UpuUl {
    /// The contents: the header octet (bit 1 = 1, bit 2 = UHP) and the 16-octet MAC.
    pub fn contents(&self) -> Vec<u8> {
        let mut v = vec![1 | u8::from(self.header_protection) << 1];
        v.extend_from_slice(self.mac.as_bytes());
        v
    }

    /// The whole IE.
    pub fn to_ie(&self, iei: Option<u8>) -> Result<Vec<u8>, Error> {
        wrap(iei, &self.contents())
    }

    /// Parses the contents (exactly 17 octets).
    pub fn parse_contents(c: &[u8]) -> Result<Self, Error> {
        if c.len() != 1 + MAC {
            return Err(Error::Malformed(
                "UPU acknowledgement is not 17 octets of contents",
            ));
        }
        if c[0] & 1 != 1 {
            return Err(Error::Malformed("UPU header: data type is not 1"));
        }
        Ok(Self {
            header_protection: c[0] & 0x02 != 0,
            mac: UpuMacIue(c[1..].try_into().expect("16 octets")),
        })
    }

    /// Parses a whole IE.
    pub fn parse_ie(ie: &[u8], iei: Option<u8>) -> Result<Self, Error> {
        Self::parse_contents(unwrap_ie(ie, iei)?)
    }

    /// The UDM's check against the expected UPU-XMAC-IUE (constant time).
    #[must_use = "a false result means the acknowledgement MAC is wrong; ignoring it skips the check"]
    pub fn matches(&self, expected: &UpuMacIue) -> bool {
        bool::from(self.mac.as_bytes().ct_eq(expected.as_bytes()))
    }
}

/// `[IEI] ‖ length (2 octets) ‖ contents`.
fn wrap(iei: Option<u8>, contents: &[u8]) -> Result<Vec<u8>, Error> {
    let len = u16::try_from(contents.len())
        .map_err(|_| Error::InvalidParameter("contents longer than 65535 octets"))?;
    let mut v = Vec::with_capacity(contents.len() + 3);
    v.extend(iei);
    v.extend_from_slice(&len.to_be_bytes());
    v.extend_from_slice(contents);
    Ok(v)
}

/// The contents of an IE; the IEI (when expected), the length and the total size are checked.
fn unwrap_ie(ie: &[u8], iei: Option<u8>) -> Result<&[u8], Error> {
    let ie = match iei {
        Some(i) => match ie.split_first() {
            Some((&first, rest)) if first == i => rest,
            _ => return Err(Error::Malformed("unexpected IEI")),
        },
        None => ie,
    };
    if ie.len() < 2 {
        return Err(Error::Malformed(
            "information element shorter than its length field",
        ));
    }
    let len = usize::from(u16::from_be_bytes([ie[0], ie[1]]));
    if ie.len() != 2 + len {
        return Err(Error::Malformed(
            "information element length does not match its contents",
        ));
    }
    Ok(&ie[2..])
}
