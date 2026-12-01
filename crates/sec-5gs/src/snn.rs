//! The serving network name (SNN, TS 33.501 clause 6.1.1.4, coded as in TS 24.501 clause 9.12.1).
//!
//! `SNN = "5G" ":" SNN-network-identifier`, with the identifier of a PLMN written `mnc<MNC>.mcc<MCC>.3gppnetwork.org`. The MNC is
//! left-padded with a zero to three digits, so MCC 234 / MNC 15 gives `5G:mnc015.mcc234.3gppnetwork.org`. For a standalone
//! non-public network the identifier is followed by `:` and the 11 hexadecimal digits of the NID.

use core::fmt;

use sec_core::Plmn;

use crate::Error;

fn is_nid(nid: &str) -> bool {
    nid.len() == 11 && nid.bytes().all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'F'))
}

/// A serving network name.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SnName(String);

impl SnName {
    /// The SNN of a PLMN: `5G:mnc015.mcc234.3gppnetwork.org`.
    pub fn from_plmn(plmn: &Plmn) -> Self {
        Self(format!(
            "5G:mnc{}.mcc{}.3gppnetwork.org",
            plmn.mnc_padded(),
            plmn.mcc()
        ))
    }

    /// The SNN of a standalone non-public network: the PLMN form followed by `:` and the NID (11 hexadecimal digits, upper case
    /// in the ABNF of TS 24.501 Table 9.12.1.1).
    pub fn from_snpn(plmn: &Plmn, nid: &str) -> Result<Self, Error> {
        if !is_nid(nid) {
            return Err(Error::InvalidSnn(
                "NID must be 11 hexadecimal digits (0-9, A-F)",
            ));
        }
        Ok(Self(format!("{}:{nid}", Self::from_plmn(plmn).0)))
    }

    /// Parses and checks the form of an SNN (PLMN or SNPN).
    pub fn parse(text: &str) -> Result<Self, Error> {
        let rest = text
            .strip_prefix("5G:")
            .ok_or(Error::InvalidSnn("must start with \"5G:\""))?;
        let (id, nid) = match rest.split_once(':') {
            Some((id, nid)) => (id, Some(nid)),
            None => (rest, None),
        };
        let digits3 = |s: &str| s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit());
        let ok = id
            .strip_prefix("mnc")
            .and_then(|r| r.split_once(".mcc"))
            .and_then(|(mnc, r)| r.split_once('.').map(|(mcc, tail)| (mnc, mcc, tail)))
            .is_some_and(|(mnc, mcc, tail)| {
                digits3(mnc) && digits3(mcc) && tail == "3gppnetwork.org"
            });
        if !ok {
            return Err(Error::InvalidSnn(
                "network identifier must be mncNNN.mccNNN.3gppnetwork.org",
            ));
        }
        if let Some(nid) = nid
            && !is_nid(nid)
        {
            return Err(Error::InvalidSnn(
                "NID must be 11 hexadecimal digits (0-9, A-F)",
            ));
        }
        Ok(Self(text.to_owned()))
    }

    /// Takes any string as the SNN without checking it. For reproducing what another implementation does with a malformed name;
    /// the KDF input is the UTF-8 octets of the string.
    pub fn from_raw(text: &str) -> Self {
        Self(text.to_owned())
    }

    /// The name as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The UTF-8 octets used as KDF parameter (an ASCII string, so NFKC normalisation leaves it unchanged).
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl fmt::Display for SnName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for SnName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SnName({})", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_example_of_ts_24_501() {
        let n = SnName::from_plmn(&Plmn::new("234", "15").unwrap());
        assert_eq!(n.as_str(), "5G:mnc015.mcc234.3gppnetwork.org");
        let n = SnName::from_snpn(&Plmn::new("234", "15").unwrap(), "123456ABCDE").unwrap();
        assert_eq!(n.as_str(), "5G:mnc015.mcc234.3gppnetwork.org:123456ABCDE");
        assert_eq!(SnName::parse(n.as_str()).unwrap(), n);
    }

    #[test]
    fn three_digit_mnc_and_parse_round_trip() {
        let n = SnName::from_plmn(&Plmn::new("310", "260").unwrap());
        assert_eq!(n.as_str(), "5G:mnc260.mcc310.3gppnetwork.org");
        assert_eq!(SnName::parse(n.as_str()).unwrap(), n);
    }

    #[test]
    fn malformed_names_are_rejected() {
        for bad in [
            "",
            "5g:mnc001.mcc001.3gppnetwork.org",
            "5G:mnc01.mcc001.3gppnetwork.org",
            "5G:mcc001.mnc001.3gppnetwork.org",
            "5G:mnc001.mcc001.3gppnetwork.com",
            "5G:mnc001.mcc001.3gppnetwork.org:",
            "5G:mnc001.mcc001.3gppnetwork.org:123456abcde",
            "5G:mnc001.mcc001.3gppnetwork.org:123456ABCDEF",
            "EAP-AKA':x",
        ] {
            assert!(SnName::parse(bad).is_err(), "{bad:?}");
        }
        assert!(SnName::from_snpn(&Plmn::new("001", "01").unwrap(), "xyz").is_err());
        // the lenient constructor takes anything
        assert_eq!(SnName::from_raw("5G:foo").as_str(), "5G:foo");
    }
}
