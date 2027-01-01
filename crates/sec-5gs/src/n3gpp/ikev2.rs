//! The IKEv2 AUTH payload value (RFC 7296 §2.15, §2.16) for the non-3GPP access of TS 33.501.
//!
//! The formulas below are those of RFC 7296 §2.15 (checked against the text; the RFC is not vendored). Their values are checked against
//! an independent implementation written from the same text (`tools/gen_n3gpp_vectors.py`), not against traffic.
//!
//! ```text
//! AUTH = prf( prf(Shared Secret, "Key Pad for IKEv2"), <SignedOctets> )
//! InitiatorSignedOctets = RealMessage1 | NonceRData | prf(SK_pi, RestOfInitIDPayload)
//! ResponderSignedOctets = RealMessage2 | NonceIData | prf(SK_pr, RestOfRespIDPayload)
//! ```
//!
//! * `RealMessage1` / `RealMessage2` are the first (IKE_SA_INIT request / response) messages as sent, from the first octet of the IKE header.
//!   The four zero octets in front of a message on UDP port 4500 (the non-ESP marker) are **not** part of it.
//! * `NonceRData` / `NonceIData` are the nonce *values* (no generic payload header) of the other side.
//! * `RestOfInitIDPayload` is the ID payload without its 4-octet generic header: the ID type, three reserved octets and the
//!   identification data.
//! * The "Shared Secret" is, for the untrusted access, KN3IWF used as the **MSK** (TS 33.501 6.2.2.1; the AUTH payloads that follow
//!   EAP-Success use the MSK, RFC 7296 §2.16) and, for the trusted access, the pre-shared key **KTIPSec** (7A.2.1.1 step 13). The
//!   responder's AUTH that comes *before* the EAP exchange is a signature with the N3IWF certificate and is not computed here.
//! * `prf` is the pseudo-random function negotiated in IKE_SA_INIT (transform type 2): the HMAC-based ones are provided.

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq;

/// The string RFC 7296 §2.15 puts through the PRF to turn the shared secret into the key of the AUTH computation.
pub const KEY_PAD: &[u8] = b"Key Pad for IKEv2";

/// An IKEv2 pseudo-random function (transform type 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prf {
    /// PRF_HMAC_SHA1, transform ID 2.
    HmacSha1,
    /// PRF_HMAC_SHA2_256, transform ID 5.
    HmacSha256,
    /// PRF_HMAC_SHA2_384, transform ID 6.
    HmacSha384,
    /// PRF_HMAC_SHA2_512, transform ID 7.
    HmacSha512,
}

impl Prf {
    /// The IANA transform ID.
    pub fn id(self) -> u16 {
        match self {
            Self::HmacSha1 => 2,
            Self::HmacSha256 => 5,
            Self::HmacSha384 => 6,
            Self::HmacSha512 => 7,
        }
    }

    /// From the transform ID.
    pub fn from_id(id: u16) -> Option<Self> {
        [
            Self::HmacSha1,
            Self::HmacSha256,
            Self::HmacSha384,
            Self::HmacSha512,
        ]
        .into_iter()
        .find(|p| p.id() == id)
    }

    /// Output length in octets.
    pub fn output_len(self) -> usize {
        match self {
            Self::HmacSha1 => 20,
            Self::HmacSha256 => 32,
            Self::HmacSha384 => 48,
            Self::HmacSha512 => 64,
        }
    }

    /// `prf(key, data)`.
    pub fn compute(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        fn run<M: Mac + KeyInit>(key: &[u8], data: &[u8]) -> Vec<u8> {
            let mut m = <M as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
            m.update(data);
            m.finalize().into_bytes().to_vec()
        }
        match self {
            Self::HmacSha1 => run::<Hmac<Sha1>>(key, data),
            Self::HmacSha256 => run::<Hmac<Sha256>>(key, data),
            Self::HmacSha384 => run::<Hmac<Sha384>>(key, data),
            Self::HmacSha512 => run::<Hmac<Sha512>>(key, data),
        }
    }
}

/// `prf(prf(shared_secret, "Key Pad for IKEv2"), signed_octets)`.
pub fn auth_value(prf: Prf, shared_secret: &[u8], signed_octets: &[u8]) -> Vec<u8> {
    let key = prf.compute(shared_secret, KEY_PAD);
    prf.compute(&key, signed_octets)
}

/// `RealMessage | Nonce | prf(SK_p, RestOfIDPayload)`: the octets signed by one side (RFC 7296 §2.15).
///
/// For the initiator: `real_message` is the IKE_SA_INIT request, `peer_nonce` the responder's nonce, `sk_p` SK_pi and
/// `id_payload_body` the initiator's ID payload without its generic header. For the responder the same with the response, the
/// initiator's nonce, SK_pr and the responder's ID payload.
pub fn signed_octets(
    prf: Prf,
    real_message: &[u8],
    peer_nonce: &[u8],
    sk_p: &[u8],
    id_payload_body: &[u8],
) -> Vec<u8> {
    let mut v = Vec::with_capacity(real_message.len() + peer_nonce.len() + prf.output_len());
    v.extend_from_slice(real_message);
    v.extend_from_slice(peer_nonce);
    v.extend_from_slice(&prf.compute(sk_p, id_payload_body));
    v
}

/// The AUTH payload data of one side from its inputs: [`signed_octets`] then [`auth_value`].
pub fn auth(
    prf: Prf,
    shared_secret: &[u8],
    real_message: &[u8],
    peer_nonce: &[u8],
    sk_p: &[u8],
    id_payload_body: &[u8],
) -> Vec<u8> {
    auth_value(
        prf,
        shared_secret,
        &signed_octets(prf, real_message, peer_nonce, sk_p, id_payload_body),
    )
}

/// Constant-time comparison of a received AUTH value with the expected one.
#[must_use = "a false result means the AUTH value is wrong; ignoring it skips the check"]
pub fn verify(expected: &[u8], received: &[u8]) -> bool {
    expected.len() == received.len() && bool::from(expected.ct_eq(received))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prf_ids_round_trip_and_lengths() {
        for p in [
            Prf::HmacSha1,
            Prf::HmacSha256,
            Prf::HmacSha384,
            Prf::HmacSha512,
        ] {
            assert_eq!(Prf::from_id(p.id()), Some(p));
            assert_eq!(p.compute(b"k", b"d").len(), p.output_len());
        }
        assert_eq!(Prf::from_id(4), None);
    }

    #[test]
    fn hmac_matches_rfc_2202_and_4231() {
        use sec_core::hex;
        // RFC 2202 test case 2 (HMAC-SHA-1) and RFC 4231 test case 2 (SHA-2 family)
        assert_eq!(
            hex::encode(&Prf::HmacSha1.compute(b"Jefe", b"what do ya want for nothing?")),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
        );
        assert_eq!(
            hex::encode(&Prf::HmacSha256.compute(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert!(
            hex::encode(&Prf::HmacSha384.compute(b"Jefe", b"what do ya want for nothing?"))
                .starts_with("af45d2e376484031")
        );
        assert!(
            hex::encode(&Prf::HmacSha512.compute(b"Jefe", b"what do ya want for nothing?"))
                .starts_with("164b7a7bfcf819e2")
        );
    }

    #[test]
    fn auth_is_the_nested_prf_of_the_signed_octets() {
        let secret = [7u8; 32];
        let so = signed_octets(Prf::HmacSha256, b"msg", b"nonce", b"skp", b"\x03\0\0\0id");
        let key = Prf::HmacSha256.compute(&secret, b"Key Pad for IKEv2");
        assert_eq!(
            auth_value(Prf::HmacSha256, &secret, &so),
            Prf::HmacSha256.compute(&key, &so)
        );
        let a = auth(
            Prf::HmacSha256,
            &secret,
            b"msg",
            b"nonce",
            b"skp",
            b"\x03\0\0\0id",
        );
        assert!(verify(&a, &auth_value(Prf::HmacSha256, &secret, &so)));
        // every input changes the value
        assert!(!verify(
            &a,
            &auth(
                Prf::HmacSha256,
                &[8; 32],
                b"msg",
                b"nonce",
                b"skp",
                b"\x03\0\0\0id"
            )
        ));
        assert!(!verify(
            &a,
            &auth(
                Prf::HmacSha256,
                &secret,
                b"msg2",
                b"nonce",
                b"skp",
                b"\x03\0\0\0id"
            )
        ));
        assert!(!verify(
            &a,
            &auth(
                Prf::HmacSha256,
                &secret,
                b"msg",
                b"nonce2",
                b"skp",
                b"\x03\0\0\0id"
            )
        ));
        assert!(!verify(
            &a,
            &auth(
                Prf::HmacSha256,
                &secret,
                b"msg",
                b"nonce",
                b"skq",
                b"\x03\0\0\0id"
            )
        ));
        assert!(!verify(
            &a,
            &auth(
                Prf::HmacSha256,
                &secret,
                b"msg",
                b"nonce",
                b"skp",
                b"\x03\0\0\0ie"
            )
        ));
        assert!(!verify(&a, &a[..31]));
    }
}
