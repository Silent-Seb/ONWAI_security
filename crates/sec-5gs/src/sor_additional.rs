//! The additional parameters of the SOR transparent container (TS 24.501 9.11.3.51, figures 9.11.3.51.2A to 9.11.3.51.11, tables
//! 9.11.3.51.2 to 9.11.3.51.4A): octet `o` and the SOR-CMCI, SOR-SNPN-SI and SOR-SNPN-SI-LS fields it announces.
//!
//! Layout after the PLMN ID and access technology list (header bit 5, the AP bit, is 1; the list type is "PLMN ID and access technology
//! list"):
//!
//! ```text
//! octet o:   bit 1 SI (SOR-CMCI present)  bit 2 SSCMI (store SOR-CMCI in the ME)
//!            bit 3 SSSI (SOR-SNPN-SI present)  bit 4 SSSLI (SOR-SNPN-SI-LS present)   bits 5-8 spare
//! SOR-CMCI:        2-octet length, rules (each: 2-octet length, Tsor-cm timer, criterion type, criterion value)
//! SOR-SNPN-SI:     2-octet length, flags (bit 1 CLSI, bit 2 CLGI), [2-octet length, n x 9-octet SNPN identity], [GIN list]
//! SOR-SNPN-SI-LS:  2-octet length, flags (bit 1 CLSLSI, bit 2 CLGLSI), [2-octet length, SNPN info ...], [GIN list]
//! ```
//!
//! What is decoded: the indicator bits, the CMCI rules (criterion types and the length of each criterion value), the SNPN identities
//! of the SOR-SNPN-SI (9 octets each, figure 9.11.3.51.11) and the framing of the SNPN info entries of the SOR-SNPN-SI-LS. What is kept
//! as octets: the SNPN info entries (time validity and location assistance, figures 9.11.3.51.10B to 9.11.3.51.11H) and the GIN lists,
//! whose layout is not decoded here. The receiving entity ignores superfluous octets at the end of a length-delimited field (the spec
//! says so for each of them), so [`SorAdditional::parse`] drops them; the SoR-MAC covers the octets as sent, so verify the MAC on the
//! raw data, never on [`SorAdditional::encode`].

use crate::Error;

const SI: u8 = 1;
const SSCMI: u8 = 1 << 1;
const SSSI: u8 = 1 << 2;
const SSSLI: u8 = 1 << 3;

/// One SOR-CMCI rule (figure 9.11.3.51.8, table 9.11.3.51.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmciRule {
    /// The Tsor-cm timer value: octet 2 of the GPRS timer IE (TS 24.008 10.5.7.3, **verify**: not local).
    pub timer: u8,
    /// The criterion type (1 DNN, 2 S-NSSAI SST, 3 SST and SD, 4 IMS registration signalling, 5 MMTEL voice, 6 MMTEL video, 7 SMS over
    /// NAS or SMSoIP, 8 SOR security check not successful, 0xFF match all; others are spare and the rule is ignored by the UE).
    pub criterion_type: u8,
    /// The criterion value: for DNN the length octet and the DNN, for an S-NSSAI the SST (and SD), otherwise empty.
    pub criterion_value: Vec<u8>,
}

impl CmciRule {
    /// The name of the criterion type, `None` for a spare value.
    pub fn criterion_name(&self) -> Option<&'static str> {
        Some(match self.criterion_type {
            0x01 => "DNN",
            0x02 => "S-NSSAI SST",
            0x03 => "S-NSSAI SST and SD",
            0x04 => "IMS registration related signalling",
            0x05 => "MMTEL voice call",
            0x06 => "MMTEL video call",
            0x07 => "SMS over NAS or SMSoIP",
            0x08 => "SOR security check not successful",
            0xFF => "match all",
            _ => return None,
        })
    }

    /// The criterion value must have the length its type needs; a rule with a spare type is not checked (it is ignored).
    fn check(&self) -> Result<(), Error> {
        let v = &self.criterion_value;
        let ok = match self.criterion_type {
            0x01 => v.first().is_some_and(|&l| usize::from(l) < v.len()),
            0x02 => !v.is_empty(),
            0x03 => v.len() >= 4,
            _ => true,
        };
        if ok {
            Ok(())
        } else {
            Err(Error::Malformed(
                "SOR-CMCI rule: criterion value shorter than its type needs",
            ))
        }
    }
}

/// The SOR-CMCI field (figure 9.11.3.51.7): the rules in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cmci {
    /// The rules.
    pub rules: Vec<CmciRule>,
}

/// The SOR-SNPN-SI field (figure 9.11.3.51.9).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SnpnSi {
    /// The CH controlled prioritized list of preferred SNPNs (CLSI): SNPN identities of 9 octets, highest priority first.
    pub preferred_snpns: Option<Vec<[u8; 9]>>,
    /// The CH controlled prioritized list of GINs (CLGI), as octets up to the end of the field.
    pub gins: Option<Vec<u8>>,
}

/// The SOR-SNPN-SI-LS field (figure 9.11.3.51.9A).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SnpnSiLs {
    /// The list of preferred SNPNs for access for localized services (CLSLSI): the SNPN info entries, each kept as octets (without its
    /// 2-octet length).
    pub preferred_snpns: Option<Vec<Vec<u8>>>,
    /// The list of preferred GINs for localized services (CLGLSI), as octets up to the end of the field.
    pub gins: Option<Vec<u8>>,
}

/// Octet `o` and the fields it announces.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SorAdditional {
    /// SSCMI: the ME stores the received SOR-CMCI (only meaningful with a SOR-CMCI).
    pub store_cmci: bool,
    /// SOR-CMCI (SI = 1).
    pub cmci: Option<Cmci>,
    /// SOR-SNPN-SI (SSSI = 1); `None` is the indication that no change of the stored SOR-SNPN-SI is needed.
    pub snpn_si: Option<SnpnSi>,
    /// SOR-SNPN-SI-LS (SSSLI = 1).
    pub snpn_si_ls: Option<SnpnSiLs>,
}

fn take<'a>(d: &'a [u8], n: usize, what: &'static str) -> Result<(&'a [u8], &'a [u8]), Error> {
    if d.len() < n {
        return Err(Error::Malformed(what));
    }
    Ok(d.split_at(n))
}

/// A 2-octet length and that many octets.
fn take16<'a>(d: &'a [u8], what: &'static str) -> Result<(&'a [u8], &'a [u8]), Error> {
    let (l, rest) = take(d, 2, what)?;
    take(rest, usize::from(u16::from_be_bytes([l[0], l[1]])), what)
}

fn put16(out: &mut Vec<u8>, body: &[u8], what: &'static str) -> Result<(), Error> {
    let n = u16::try_from(body.len()).map_err(|_| Error::InvalidParameter(what))?;
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(body);
    Ok(())
}

impl SorAdditional {
    /// Parses octet `o` and what follows it (`d` starts at octet `o`).
    ///
    /// # Errors
    /// [`Error::Malformed`] for a field that is cut short, a length that does not fit, a CMCI rule of a known type with too short a
    /// criterion value, or a list whose length is not a multiple of the 9-octet SNPN identity.
    pub fn parse(d: &[u8]) -> Result<Self, Error> {
        let (&o, mut rest) = d
            .split_first()
            .ok_or(Error::Malformed("SOR: octet o missing"))?;
        let mut out = Self {
            store_cmci: o & SSCMI != 0,
            ..Self::default()
        };
        if o & SI != 0 {
            let (body, r) = take16(rest, "SOR-CMCI cut short")?;
            rest = r;
            let mut b = body;
            let mut rules = Vec::new();
            while !b.is_empty() {
                let (rule, r) = take16(b, "SOR-CMCI rule cut short")?;
                b = r;
                if rule.len() < 2 {
                    return Err(Error::Malformed("SOR-CMCI rule shorter than 2 octets"));
                }
                let rule = CmciRule {
                    timer: rule[0],
                    criterion_type: rule[1],
                    criterion_value: rule[2..].to_vec(),
                };
                rule.check()?;
                rules.push(rule);
            }
            out.cmci = Some(Cmci { rules });
        }
        if o & SSSI != 0 {
            let (body, r) = take16(rest, "SOR-SNPN-SI cut short")?;
            rest = r;
            out.snpn_si = Some(parse_snpn_si(body)?);
        }
        if o & SSSLI != 0 {
            let (body, r) = take16(rest, "SOR-SNPN-SI-LS cut short")?;
            rest = r;
            out.snpn_si_ls = Some(parse_snpn_si_ls(body)?);
        }
        let _ = rest; // octets after the last announced field are not defined: ignored
        Ok(out)
    }

    /// Encodes octet `o` and the fields, in the order of figure 9.11.3.51.2A.
    ///
    /// # Errors
    /// [`Error::InvalidParameter`] when a field is longer than a 2-octet length allows, or a CMCI rule's criterion value does not fit
    /// its type.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let bit = |present: bool, mask: u8| if present { mask } else { 0 };
        let o = bit(self.cmci.is_some(), SI)
            | bit(self.store_cmci, SSCMI)
            | bit(self.snpn_si.is_some(), SSSI)
            | bit(self.snpn_si_ls.is_some(), SSSLI);
        let mut out = vec![o];
        if let Some(c) = &self.cmci {
            let mut body = Vec::new();
            for r in &c.rules {
                r.check()
                    .map_err(|_| Error::InvalidParameter("SOR-CMCI rule: criterion value"))?;
                let mut rule = vec![r.timer, r.criterion_type];
                rule.extend_from_slice(&r.criterion_value);
                put16(&mut body, &rule, "SOR-CMCI rule too long")?;
            }
            put16(&mut out, &body, "SOR-CMCI too long")?;
        }
        if let Some(s) = &self.snpn_si {
            let mut body =
                vec![u8::from(s.preferred_snpns.is_some()) | u8::from(s.gins.is_some()) << 1];
            if let Some(l) = &s.preferred_snpns {
                let flat: Vec<u8> = l.iter().flatten().copied().collect();
                put16(&mut body, &flat, "SNPN list too long")?;
            }
            if let Some(g) = &s.gins {
                body.extend_from_slice(g);
            }
            put16(&mut out, &body, "SOR-SNPN-SI too long")?;
        }
        if let Some(s) = &self.snpn_si_ls {
            let mut body =
                vec![u8::from(s.preferred_snpns.is_some()) | u8::from(s.gins.is_some()) << 1];
            if let Some(l) = &s.preferred_snpns {
                let mut flat = Vec::new();
                for info in l {
                    put16(&mut flat, info, "SNPN info too long")?;
                }
                put16(&mut body, &flat, "SNPN info list too long")?;
            }
            if let Some(g) = &s.gins {
                body.extend_from_slice(g);
            }
            put16(&mut out, &body, "SOR-SNPN-SI-LS too long")?;
        }
        Ok(out)
    }
}

fn parse_snpn_si(body: &[u8]) -> Result<SnpnSi, Error> {
    let (&flags, mut rest) = body
        .split_first()
        .ok_or(Error::Malformed("SOR-SNPN-SI flags missing"))?;
    let mut out = SnpnSi::default();
    if flags & 1 != 0 {
        let (list, r) = take16(rest, "SOR-SNPN-SI list of SNPNs cut short")?;
        rest = r;
        if !list.len().is_multiple_of(9) {
            return Err(Error::Malformed(
                "SOR-SNPN-SI: the SNPN list is not a multiple of 9 octets",
            ));
        }
        out.preferred_snpns = Some(list.as_chunks::<9>().0.to_vec());
    }
    if flags & 2 != 0 {
        out.gins = Some(rest.to_vec());
    }
    Ok(out)
}

fn parse_snpn_si_ls(body: &[u8]) -> Result<SnpnSiLs, Error> {
    let (&flags, mut rest) = body
        .split_first()
        .ok_or(Error::Malformed("SOR-SNPN-SI-LS flags missing"))?;
    let mut out = SnpnSiLs::default();
    if flags & 1 != 0 {
        let (mut list, r) = take16(rest, "SOR-SNPN-SI-LS list of SNPN info cut short")?;
        rest = r;
        let mut infos = Vec::new();
        while !list.is_empty() {
            let (info, r) = take16(list, "SNPN info cut short")?;
            list = r;
            infos.push(info.to_vec());
        }
        out.preferred_snpns = Some(infos);
    }
    if flags & 2 != 0 {
        out.gins = Some(rest.to_vec());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(t: u8, ty: u8, v: &[u8]) -> CmciRule {
        CmciRule {
            timer: t,
            criterion_type: ty,
            criterion_value: v.to_vec(),
        }
    }

    /// Octets written by hand from figures 9.11.3.51.7 and 9.11.3.51.8: o = SI | SSCMI, SOR-CMCI length 17 (0x0011), three rules:
    /// rule 1 timer 0x21, type 2 (SST), SST 5 (contents 3 octets); rule 2 timer 0x3F, type 1 (DNN) "ims" as length octet and name
    /// (contents 6 octets); rule 3 timer 0, type 0xFF (match all, contents 2 octets).
    #[test]
    fn cmci_by_hand() {
        let d = [
            0x03, // o: SI, SSCMI
            0x00, 0x11, // SOR-CMCI length 17
            0x00, 0x03, 0x21, 0x02, 0x05, // rule 1: SST 5
            0x00, 0x06, 0x3F, 0x01, 0x03, b'i', b'm', b's', // rule 2: DNN ims
            0x00, 0x02, 0x00, 0xFF, // rule 3: match all, timer 0 (deactivated -> infinity)
        ];
        let a = SorAdditional::parse(&d).unwrap();
        assert!(a.store_cmci && a.snpn_si.is_none() && a.snpn_si_ls.is_none());
        let rules = a.cmci.as_ref().unwrap().rules.clone();
        assert_eq!(
            rules,
            vec![
                rule(0x21, 2, &[5]),
                rule(0x3F, 1, &[3, b'i', b'm', b's']),
                rule(0x00, 0xFF, &[])
            ]
        );
        assert_eq!(rules[1].criterion_name(), Some("DNN"));
        assert_eq!(a.encode().unwrap(), d);
    }

    #[test]
    fn snpn_si_and_ls_by_hand() {
        let snpn = [0x00, 0xF1, 0x10, 0x01, 0x12, 0x34, 0x56, 0x78, 0x9A];
        let mut d = vec![0x0C]; // SSSI | SSSLI
        // SOR-SNPN-SI: flags CLSI | CLGI, list of 2 SNPNs, then 3 octets of GIN list
        let mut si = vec![0x03, 0x00, 0x12];
        si.extend_from_slice(&snpn);
        si.extend_from_slice(&snpn);
        si.extend_from_slice(&[0xAA, 0xBB, 0xCC]);
        d.extend_from_slice(&(si.len() as u16).to_be_bytes());
        d.extend_from_slice(&si);
        // SOR-SNPN-SI-LS: flags CLSLSI, one SNPN info of 3 octets
        let ls = vec![0x01, 0x00, 0x05, 0x00, 0x03, 0x07, 0x08, 0x09];
        d.extend_from_slice(&(ls.len() as u16).to_be_bytes());
        d.extend_from_slice(&ls);
        let a = SorAdditional::parse(&d).unwrap();
        assert!(a.cmci.is_none() && !a.store_cmci);
        let s = a.snpn_si.as_ref().unwrap();
        assert_eq!(s.preferred_snpns, Some(vec![snpn, snpn]));
        assert_eq!(s.gins, Some(vec![0xAA, 0xBB, 0xCC]));
        let l = a.snpn_si_ls.as_ref().unwrap();
        assert_eq!(l.preferred_snpns, Some(vec![vec![0x07, 0x08, 0x09]]));
        assert_eq!(l.gins, None);
        assert_eq!(a.encode().unwrap(), d);
    }

    #[test]
    fn indicator_only_and_no_change_indication() {
        // o = 0: nothing present (SSSI = 0 is the "no change of the stored SOR-SNPN-SI" indication)
        let a = SorAdditional::parse(&[0x00]).unwrap();
        assert_eq!(a, SorAdditional::default());
        assert_eq!(a.encode().unwrap(), [0x00]);
        // spare bits are ignored, SSCMI alone is kept
        let a = SorAdditional::parse(&[0xF2]).unwrap();
        assert!(a.store_cmci && a.cmci.is_none());
    }

    #[test]
    fn rejects_cut_and_inconsistent_fields() {
        for bad in [
            &[][..],
            &[0x01],                                                 // SI without a length
            &[0x01, 0x00, 0x05, 0x00, 0x01],                         // CMCI longer than the data
            &[0x01, 0x00, 0x03, 0x00, 0x01, 0x00],                   // rule of one octet
            &[0x01, 0x00, 0x05, 0x00, 0x03, 0x00, 0x03, 0x01],       // type 3 needs SST and SD
            &[0x01, 0x00, 0x06, 0x00, 0x04, 0x00, 0x01, 0x05, b'a'], // DNN length 5 but one octet
            &[0x04, 0x00, 0x00],                                     // SOR-SNPN-SI without flags
            &[0x04, 0x00, 0x04, 0x01, 0x00, 0x01, 0x00],             // SNPN list of 1 octet
        ] {
            assert!(SorAdditional::parse(bad).is_err(), "{bad:02x?}");
        }
        // an unknown criterion type is kept (the UE ignores the rule), its value is not checked
        let a = SorAdditional::parse(&[0x01, 0x00, 0x05, 0x00, 0x03, 0x00, 0x7E, 0x01]).unwrap();
        assert_eq!(a.cmci.unwrap().rules[0].criterion_name(), None);
    }

    #[test]
    fn superfluous_octets_are_dropped() {
        // octets after the last announced field are not defined and are ignored
        let a = SorAdditional::parse(&[0x00, 0xDE, 0xAD]).unwrap();
        assert_eq!(a, SorAdditional::default());
    }

    #[test]
    fn encode_rejects_values_that_do_not_fit() {
        let a = SorAdditional {
            cmci: Some(Cmci {
                rules: vec![rule(0, 3, &[1])],
            }),
            ..SorAdditional::default()
        };
        assert!(a.encode().is_err());
        let big = SorAdditional {
            snpn_si: Some(SnpnSi {
                preferred_snpns: None,
                gins: Some(vec![0; 70000]),
            }),
            ..SorAdditional::default()
        };
        assert!(big.encode().is_err());
    }
}
