//! Which 5GMM messages a receiver processes without integrity protection (TS 24.501 4.4.4.2 for the UE, 4.4.4.3 for the AMF).
//!
//! The rules are about the *state* of the NAS signalling connection: before "the secure exchange of NAS messages has been
//! established" a short list of messages is accepted plain; afterwards nothing unprotected is processed. The functions take the plain
//! message (to read the message type and the one cause or identity type that some rules look at) and that state as a flag; they do
//! not verify a MAC.
//!
//! The AMF additionally processes a longer list of messages **even if their MAC fails or cannot be verified** while a current context
//! exists but the secure exchange is not established yet (4.4.4.3, NOTE 3): [`amf_ignores_mac_failure`].
//!
//! Only 5GS is covered: the EPS rules of TS 24.301 are not implemented.

const EPD_5GMM: u8 = 0x7E;

// 5GMM message types (TS 24.501 table 9.7.1).
const REGISTRATION_REQUEST: u8 = 0x41;
const REGISTRATION_REJECT: u8 = 0x44;
const DEREGISTRATION_REQUEST_UE: u8 = 0x45;
const DEREGISTRATION_ACCEPT_UE: u8 = 0x46;
const DEREGISTRATION_ACCEPT_NET: u8 = 0x48;
const SERVICE_REQUEST: u8 = 0x4C;
const SERVICE_REJECT: u8 = 0x4D;
const CONTROL_PLANE_SERVICE_REQUEST: u8 = 0x4F;
const AUTHENTICATION_REQUEST: u8 = 0x56;
const AUTHENTICATION_RESPONSE: u8 = 0x57;
const AUTHENTICATION_REJECT: u8 = 0x58;
const AUTHENTICATION_FAILURE: u8 = 0x59;
const AUTHENTICATION_RESULT: u8 = 0x5A;
const IDENTITY_REQUEST: u8 = 0x5B;
const IDENTITY_RESPONSE: u8 = 0x5C;
const SECURITY_MODE_REJECT: u8 = 0x5F;

/// The message type of a plain 5GMM message.
fn message_type(plain: &[u8]) -> Option<u8> {
    (plain.len() >= 3 && plain[0] == EPD_5GMM).then(|| plain[2])
}

/// The 5GMM cause of a REGISTRATION REJECT or SERVICE REJECT (the octet after the message type).
fn cause(plain: &[u8]) -> Option<u8> {
    plain.get(3).copied()
}

/// Whether an IDENTITY REQUEST asks for the SUCI: the requested type is the low nibble of octet 4 (bits 3 to 1 of the 5GS identity
/// type, table 9.11.3.3.1; the unused value 0 is read as SUCI). `None` for any other message. The IDENTITY RESPONSE does not repeat the
/// type, so the AMF remembers what it asked for.
pub fn identity_request_asks_for_suci(plain: &[u8]) -> Option<bool> {
    if message_type(plain)? != IDENTITY_REQUEST {
        return None;
    }
    let t = plain.get(3)? & 0x07;
    // 001 is the SUCI; 000 is the only unused value and is read as SUCI (the others are 5G-GUTI, IMEI, 5G-S-TMSI, IMEISV, MAC, EUI-64)
    Some(t <= 1)
}

/// UE side (4.4.4.2): may the 5GMM entity of the UE process this plain (not integrity protected) message?
///
/// * `secure_exchange`: the network has established the secure exchange of 5GS NAS messages for the connection. Then the answer is
///   always `false`: an unprotected message is discarded.
/// * `deregistration_switch_off`: the UE's own DEREGISTRATION REQUEST was for switch off, so a DEREGISTRATION ACCEPT is not
///   accepted plain ("DEREGISTRATION ACCEPT (for non switch off)").
///
/// Before that, the accepted messages are IDENTITY REQUEST for the SUCI, AUTHENTICATION REQUEST, RESULT and REJECT, REGISTRATION REJECT
/// with a 5GMM cause other than #76, #78, #81, #82, DEREGISTRATION ACCEPT and SERVICE REJECT with a cause other than #76, #78.
pub fn ue_may_process_unprotected(
    plain: &[u8],
    secure_exchange: bool,
    deregistration_switch_off: bool,
) -> bool {
    if secure_exchange {
        return false;
    }
    match message_type(plain) {
        Some(AUTHENTICATION_REQUEST | AUTHENTICATION_RESULT | AUTHENTICATION_REJECT) => true,
        Some(IDENTITY_REQUEST) => identity_request_asks_for_suci(plain) == Some(true),
        Some(REGISTRATION_REJECT) => cause(plain).is_some_and(|c| !matches!(c, 76 | 78 | 81 | 82)),
        Some(SERVICE_REJECT) => cause(plain).is_some_and(|c| !matches!(c, 76 | 78)),
        Some(DEREGISTRATION_ACCEPT_UE) => !deregistration_switch_off,
        _ => false,
    }
}

/// AMF side (4.4.4.3): may the 5GMM entity of the AMF process this plain message?
///
/// `secure_exchange` as for the UE (then always `false`). `requested_suci` says whether the AMF's outstanding IDENTITY REQUEST asked
/// for the SUCI (the IDENTITY RESPONSE is accepted plain only then). Before the secure exchange: REGISTRATION REQUEST, IDENTITY
/// RESPONSE (SUCI), AUTHENTICATION RESPONSE, AUTHENTICATION FAILURE, SECURITY MODE REJECT, DEREGISTRATION REQUEST and DEREGISTRATION
/// ACCEPT.
pub fn amf_may_process_unprotected(
    plain: &[u8],
    secure_exchange: bool,
    requested_suci: bool,
) -> bool {
    if secure_exchange {
        return false;
    }
    match message_type(plain) {
        Some(
            REGISTRATION_REQUEST
            | AUTHENTICATION_RESPONSE
            | AUTHENTICATION_FAILURE
            | SECURITY_MODE_REJECT
            | DEREGISTRATION_REQUEST_UE
            | DEREGISTRATION_ACCEPT_NET,
        ) => true,
        Some(IDENTITY_RESPONSE) => requested_suci,
        _ => false,
    }
}

/// AMF side (4.4.4.3, NOTE 3): while a current 5G NAS security context exists but the secure exchange is not established, these
/// messages are processed even if the MAC fails or cannot be verified, because the UE may have protected them with a context the
/// network no longer has: the list of [`amf_may_process_unprotected`] (the IDENTITY RESPONSE only if the SUCI was requested) plus
/// SERVICE REQUEST and CONTROL PLANE SERVICE REQUEST. `false` once the secure exchange is established.
pub fn amf_ignores_mac_failure(plain: &[u8], secure_exchange: bool, requested_suci: bool) -> bool {
    !secure_exchange
        && (amf_may_process_unprotected(plain, false, requested_suci)
            || matches!(
                message_type(plain),
                Some(SERVICE_REQUEST | CONTROL_PLANE_SERVICE_REQUEST)
            ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(t: u8, rest: &[u8]) -> Vec<u8> {
        let mut v = vec![0x7E, 0x00, t];
        v.extend_from_slice(rest);
        v
    }

    #[test]
    fn identity_request_type_is_read_from_the_low_nibble() {
        assert_eq!(
            identity_request_asks_for_suci(&m(0x5B, &[0x01])),
            Some(true)
        );
        assert_eq!(
            identity_request_asks_for_suci(&m(0x5B, &[0x02])),
            Some(false)
        ); // 5G-GUTI
        assert_eq!(
            identity_request_asks_for_suci(&m(0x5B, &[0x03])),
            Some(false)
        ); // IMEI
        assert_eq!(
            identity_request_asks_for_suci(&m(0x5B, &[0x05])),
            Some(false)
        ); // IMEISV
        assert_eq!(
            identity_request_asks_for_suci(&m(0x5B, &[0x00])),
            Some(true)
        ); // unused: read as SUCI
        assert_eq!(
            identity_request_asks_for_suci(&m(0x5B, &[0xF1])),
            Some(true)
        ); // spare bit and high nibble ignored
        assert_eq!(identity_request_asks_for_suci(&m(0x41, &[0x01])), None);
        assert_eq!(identity_request_asks_for_suci(&[0x7E, 0x00]), None);
    }

    #[test]
    fn ue_list_of_4_4_4_2() {
        let ok = |p: &[u8]| ue_may_process_unprotected(p, false, false);
        assert!(ok(&m(0x56, &[])) && ok(&m(0x5A, &[])) && ok(&m(0x58, &[])));
        assert!(ok(&m(0x5B, &[0x01])) && !ok(&m(0x5B, &[0x02])));
        for c in [76, 78, 81, 82] {
            assert!(!ok(&m(0x44, &[c])), "registration reject #{c}");
        }
        assert!(ok(&m(0x44, &[11])) && !ok(&m(0x44, &[])));
        assert!(!ok(&m(0x4D, &[76])) && !ok(&m(0x4D, &[78])) && ok(&m(0x4D, &[81])));
        // deregistration accept: not for switch off
        assert!(ok(&m(0x46, &[])));
        assert!(!ue_may_process_unprotected(&m(0x46, &[]), false, true));
        // everything else is refused: SECURITY MODE COMMAND, REGISTRATION ACCEPT, DL NAS TRANSPORT, a 5GSM message, a short one
        for p in [
            m(0x5D, &[]),
            m(0x42, &[]),
            m(0x68, &[]),
            vec![0x2E, 0x01, 0xC1],
            vec![],
        ] {
            assert!(!ok(&p), "{p:02x?}");
        }
        // after the secure exchange nothing unprotected is processed
        assert!(!ue_may_process_unprotected(&m(0x56, &[]), true, false));
    }

    #[test]
    fn amf_list_of_4_4_4_3() {
        let ok = |p: &[u8], suci| amf_may_process_unprotected(p, false, suci);
        for t in [0x41, 0x57, 0x59, 0x5F, 0x45, 0x48] {
            assert!(ok(&m(t, &[]), false), "{t:#x}");
        }
        assert!(ok(&m(0x5C, &[]), true) && !ok(&m(0x5C, &[]), false));
        // not in the list: SERVICE REQUEST, SECURITY MODE COMPLETE, UL NAS TRANSPORT, REGISTRATION COMPLETE
        for t in [0x4C, 0x4F, 0x5E, 0x67, 0x43] {
            assert!(!ok(&m(t, &[]), true), "{t:#x}");
        }
        assert!(!amf_may_process_unprotected(&m(0x41, &[]), true, true));
    }

    #[test]
    fn amf_processes_these_even_when_the_mac_fails() {
        let f = |t, secure| amf_ignores_mac_failure(&m(t, &[]), secure, true);
        for t in [0x41, 0x5C, 0x57, 0x59, 0x5F, 0x45, 0x48, 0x4C, 0x4F] {
            assert!(f(t, false), "{t:#x}");
            assert!(!f(t, true), "{t:#x} after the secure exchange");
        }
        for t in [0x5E, 0x67, 0x43] {
            assert!(!f(t, false), "{t:#x}");
        }
        assert!(!amf_ignores_mac_failure(&m(0x5C, &[]), false, false));
    }
}
