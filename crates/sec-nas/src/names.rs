//! Names of the 5GS NAS message types (TS 24.501 Tables 9.7.1 and 9.7.2).

/// The name of a 5GMM message type (EPD `0x7E`), if it is defined.
pub fn mm_name(message_type: u8) -> Option<&'static str> {
    Some(match message_type {
        0x41 => "Registration request",
        0x42 => "Registration accept",
        0x43 => "Registration complete",
        0x44 => "Registration reject",
        0x45 => "Deregistration request (UE originating)",
        0x46 => "Deregistration accept (UE originating)",
        0x47 => "Deregistration request (UE terminated)",
        0x48 => "Deregistration accept (UE terminated)",
        0x4C => "Service request",
        0x4D => "Service reject",
        0x4E => "Service accept",
        0x4F => "Control plane service request",
        0x50 => "Network slice-specific authentication command",
        0x51 => "Network slice-specific authentication complete",
        0x52 => "Network slice-specific authentication result",
        0x54 => "Configuration update command",
        0x55 => "Configuration update complete",
        0x56 => "Authentication request",
        0x57 => "Authentication response",
        0x58 => "Authentication reject",
        0x59 => "Authentication failure",
        0x5A => "Authentication result",
        0x5B => "Identity request",
        0x5C => "Identity response",
        0x5D => "Security mode command",
        0x5E => "Security mode complete",
        0x5F => "Security mode reject",
        0x64 => "5GMM status",
        0x65 => "Notification",
        0x66 => "Notification response",
        0x67 => "UL NAS transport",
        0x68 => "DL NAS transport",
        0x69 => "Relay key request",
        0x6A => "Relay key accept",
        0x6B => "Relay key reject",
        0x6C => "Relay authentication request",
        0x6D => "Relay authentication response",
        _ => return None,
    })
}

/// The name of a 5GSM message type (EPD `0x2E`), if it is defined.
pub fn sm_name(message_type: u8) -> Option<&'static str> {
    Some(match message_type {
        0xC1 => "PDU session establishment request",
        0xC2 => "PDU session establishment accept",
        0xC3 => "PDU session establishment reject",
        0xC5 => "PDU session authentication command",
        0xC6 => "PDU session authentication complete",
        0xC7 => "PDU session authentication result",
        0xC9 => "PDU session modification request",
        0xCA => "PDU session modification reject",
        0xCB => "PDU session modification command",
        0xCC => "PDU session modification complete",
        0xCD => "PDU session modification command reject",
        0xD1 => "PDU session release request",
        0xD2 => "PDU session release reject",
        0xD3 => "PDU session release command",
        0xD4 => "PDU session release complete",
        0xD6 => "5GSM status",
        0xD8 => "Service-level authentication command",
        0xD9 => "Service-level authentication complete",
        0xDA => "Remote UE report",
        0xDB => "Remote UE report response",
        _ => return None,
    })
}

/// A description of a plain 5GS NAS message: EPD, and for 5GMM the type name. 5GSM messages carry the PDU session identity in octet 2
/// and the procedure transaction identity in octet 3, so the message type is octet 4.
pub fn describe_5gs(plain: &[u8]) -> String {
    match plain.first() {
        Some(0x7E) if plain.len() >= 3 => format!(
            "5GMM {}",
            mm_name(plain[2])
                .map_or_else(|| format!("message type {:#04x}", plain[2]), str::to_owned)
        ),
        Some(0x2E) if plain.len() >= 4 => format!(
            "5GSM {}",
            sm_name(plain[3])
                .map_or_else(|| format!("message type {:#04x}", plain[3]), str::to_owned)
        ),
        Some(e) => format!("extended protocol discriminator {e:#04x}"),
        None => "empty".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(mm_name(0x5D), Some("Security mode command"));
        assert_eq!(sm_name(0xC1), Some("PDU session establishment request"));
        assert_eq!(mm_name(0x00), None);
        assert_eq!(
            describe_5gs(&[0x7E, 0x00, 0x5E]),
            "5GMM Security mode complete"
        );
        assert_eq!(
            describe_5gs(&[0x2E, 0x01, 0x01, 0xC1]),
            "5GSM PDU session establishment request"
        );
        assert!(describe_5gs(&[0x7E, 0x00, 0x99]).contains("0x99"));
    }
}
