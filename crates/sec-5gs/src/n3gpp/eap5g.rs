//! The EAP-5G packet envelope (TS 33.501 7.2.1; the packet format is TS 24.502, **not local: every field here is marked verify**).
//!
//! EAP-5G is a vendor-specific EAP method that uses the "Expanded" EAP type with the 3GPP Vendor-Id, to carry NAS messages between the
//! UE and the N3IWF (untrusted access) or the TNGF (trusted access) before the IPsec SA exists. Recalled layout of a Request or
//! Response:
//!
//! ```text
//! Code (1) | Identifier (1) | Length (2) | Type = 254 (1) | Vendor-Id = 0x0028AF = 10415 (3) | Vendor-Type = 3 (4)
//! | Message-Id (1) | Spare (1) | Extensions (variable)
//! ```
//!
//! EAP-Success and EAP-Failure are the plain 4-octet packets of RFC 3748. **Only this envelope is implemented.** The Message-Id
//! values (5G-Start, 5G-NAS, 5G-Notification, 5G-Stop) and the coding of the extensions (AN-Parameters, NAS-PDU, …) are left as raw
//! octets because they could not be checked against TS 24.502; they will be named once that specification is supplied. The EAP-5G
//! exchange carries no keys: KN3IWF / KTNGF are derived from the NAS COUNT of the NAS Security Mode Complete inside it
//! ([`crate::n3gpp`]).

use crate::Error;

/// EAP Type "Expanded" (RFC 3748 §5.7).
pub const TYPE_EXPANDED: u8 = 254;
/// The 3GPP Vendor-Id (SMI Private Enterprise Code 10415).
pub const VENDOR_ID_3GPP: u32 = 10415;
/// The Vendor-Type of EAP-5G (**verify**).
pub const VENDOR_TYPE_EAP_5G: u32 = 3;

const CODE_REQUEST: u8 = 1;
const CODE_RESPONSE: u8 = 2;
const CODE_SUCCESS: u8 = 3;
const CODE_FAILURE: u8 = 4;
const HEADER: usize = 4;
const FIXED: usize = HEADER + 1 + 3 + 4 + 2;

/// An EAP packet as the EAP-5G exchange uses it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Eap5g {
    /// EAP-Request of the EAP-5G method (sent by the N3IWF / TNGF).
    Request(Message),
    /// EAP-Response of the EAP-5G method (sent by the UE).
    Response(Message),
    /// EAP-Success (the N3IWF / TNGF ends the session after receiving the key, 7.2.1 step 13).
    Success {
        /// EAP Identifier.
        identifier: u8,
    },
    /// EAP-Failure (the N3IWF has no key from the AMF).
    Failure {
        /// EAP Identifier.
        identifier: u8,
    },
}

/// The body of a Request or Response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// EAP Identifier.
    pub identifier: u8,
    /// The Message-Id octet (**verify**: values from TS 24.502).
    pub message_id: u8,
    /// The spare octet (sent as 0; kept as received).
    pub spare: u8,
    /// The extensions, raw.
    pub extensions: Vec<u8>,
}

impl Eap5g {
    /// Encodes the packet.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        match self {
            Self::Success { identifier } => Ok(vec![CODE_SUCCESS, *identifier, 0, 4]),
            Self::Failure { identifier } => Ok(vec![CODE_FAILURE, *identifier, 0, 4]),
            Self::Request(m) => m.encode(CODE_REQUEST),
            Self::Response(m) => m.encode(CODE_RESPONSE),
        }
    }

    /// Parses one packet. Octets after the EAP Length are ignored (lower-layer padding). Anything but an EAP-5G Request or Response
    /// with the expanded type, the 3GPP Vendor-Id and Vendor-Type 3 is an error.
    pub fn parse(b: &[u8]) -> Result<Self, Error> {
        if b.len() < HEADER {
            return Err(Error::Malformed("EAP packet shorter than its header"));
        }
        let len = usize::from(u16::from_be_bytes([b[2], b[3]]));
        if len < HEADER || len > b.len() {
            return Err(Error::Malformed("EAP Length does not fit the packet"));
        }
        let b = &b[..len];
        let identifier = b[1];
        match b[0] {
            CODE_SUCCESS | CODE_FAILURE => {
                if len != HEADER {
                    return Err(Error::Malformed("EAP-Success/Failure carries no data"));
                }
                Ok(if b[0] == CODE_SUCCESS {
                    Self::Success { identifier }
                } else {
                    Self::Failure { identifier }
                })
            }
            code @ (CODE_REQUEST | CODE_RESPONSE) => {
                if len < FIXED {
                    return Err(Error::Malformed(
                        "EAP-5G packet shorter than its fixed part",
                    ));
                }
                if b[4] != TYPE_EXPANDED {
                    return Err(Error::Malformed("not an expanded-type EAP packet"));
                }
                let vendor = u32::from_be_bytes([0, b[5], b[6], b[7]]);
                let vendor_type = u32::from_be_bytes([b[8], b[9], b[10], b[11]]);
                if vendor != VENDOR_ID_3GPP || vendor_type != VENDOR_TYPE_EAP_5G {
                    return Err(Error::Malformed("not the 3GPP EAP-5G method"));
                }
                let m = Message {
                    identifier,
                    message_id: b[12],
                    spare: b[13],
                    extensions: b[FIXED..].to_vec(),
                };
                Ok(if code == CODE_REQUEST {
                    Self::Request(m)
                } else {
                    Self::Response(m)
                })
            }
            _ => Err(Error::Malformed("unknown EAP code")),
        }
    }
}

impl Message {
    fn encode(&self, code: u8) -> Result<Vec<u8>, Error> {
        let len = FIXED + self.extensions.len();
        let len16 = u16::try_from(len)
            .map_err(|_| Error::Malformed("EAP packet longer than 65535 octets"))?;
        let mut v = Vec::with_capacity(len);
        v.push(code);
        v.push(self.identifier);
        v.extend_from_slice(&len16.to_be_bytes());
        v.push(TYPE_EXPANDED);
        v.extend_from_slice(&VENDOR_ID_3GPP.to_be_bytes()[1..]);
        v.extend_from_slice(&VENDOR_TYPE_EAP_5G.to_be_bytes());
        v.push(self.message_id);
        v.push(self.spare);
        v.extend_from_slice(&self.extensions);
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_and_round_trip() {
        let p = Eap5g::Request(Message {
            identifier: 9,
            message_id: 2,
            spare: 0,
            extensions: vec![],
        });
        let b = p.encode().unwrap();
        assert_eq!(b, [1, 9, 0, 14, 254, 0x00, 0x28, 0xAF, 0, 0, 0, 3, 2, 0]);
        assert_eq!(Eap5g::parse(&b).unwrap(), p);
        let r = Eap5g::Response(Message {
            identifier: 9,
            message_id: 3,
            spare: 0,
            extensions: vec![1, 2, 3],
        });
        assert_eq!(Eap5g::parse(&r.encode().unwrap()).unwrap(), r);
        for p in [
            Eap5g::Success { identifier: 4 },
            Eap5g::Failure { identifier: 4 },
        ] {
            assert_eq!(Eap5g::parse(&p.encode().unwrap()).unwrap(), p);
        }
    }

    #[test]
    fn rejects_other_methods_and_bad_lengths() {
        let mut b = Eap5g::Request(Message {
            identifier: 1,
            message_id: 1,
            spare: 0,
            extensions: vec![],
        })
        .encode()
        .unwrap();
        // padding after the EAP Length is ignored
        let mut padded = b.clone();
        padded.extend_from_slice(&[0, 0, 0]);
        assert!(Eap5g::parse(&padded).is_ok());
        for (i, v) in [(4usize, 23u8), (6, 0), (11, 4)] {
            let mut bad = b.clone();
            bad[i] = v;
            assert!(Eap5g::parse(&bad).is_err(), "octet {i}");
        }
        b[3] = 200;
        assert!(Eap5g::parse(&b).is_err());
        assert!(Eap5g::parse(&[1, 1, 0]).is_err());
        assert!(Eap5g::parse(&[3, 1, 0, 5, 0]).is_err());
        assert!(Eap5g::parse(&[9, 1, 0, 4]).is_err());
        let too_long = Eap5g::Request(Message {
            identifier: 1,
            message_id: 1,
            spare: 0,
            extensions: vec![0; 70000],
        });
        assert!(too_long.encode().is_err());
    }
}
