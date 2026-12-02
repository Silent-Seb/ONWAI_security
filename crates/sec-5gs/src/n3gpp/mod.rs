//! Non-3GPP access: the key hierarchy and the pieces of the procedures that carry keys (TS 33.501 clauses 7, 7A, 7B).
//!
//! | access | AMF key (A.9, access type 0x02) | what the network function derives | where the keys go |
//! |---|---|---|---|
//! | untrusted, UE ↔ N3IWF (7.2.1) | **KN3IWF**, uplink NAS COUNT of NAS connection 0x02 | none | KN3IWF is the IKEv2 **MSK**: the AUTH payloads are computed with it ([`ikev2`]) |
//! | trusted, UE ↔ TNGF (7A.2.1) | **KTNGF**, same COUNT rule | KTIPSec (0x01), KTNAP (0x02), KFT (0x03) by A.22 | KTIPSec is the IKEv2 PSK between UE and TNGF (NULL encryption), KTNAP the IEEE 802.11 PMK, KFT the FT root (MPMK) |
//! | trusted, N5CW ↔ TWIF (7A.2.4) | **KTWIF**, uplink COUNT **0** (no NAS over WLAN) | KTNAP, KFT | same as above, no KTIPSec |
//! | wireline, 5G-RG / FN-RG ↔ W-AGF (7B.2) | **KWAGF**, COUNT of connection 0x02 | none specified (use is left open) | |
//! | AUN3 behind a 5G-RG with 5G key hierarchy (7B.7.3) | **KWAGF**, uplink COUNT **0** | none | KWAGF is the PMK on a WLAN layer 2 |
//! | AUN3 without the hierarchy (7B.7.2) | none: the AUSF returns the **MSK** and no KAUSF | none | the first 256 bits of the MSK are the PMK |
//!
//! Annex S (NSWO) is not covered. The NAS COUNTs of the non-3GPP connection (identifier 0x02) are separate from the 3GPP ones; at the
//! first non-3GPP registration to an AMF that already serves the UE over 3GPP access the uplink COUNT for the integrity check is 0
//! ([`non_3gpp_ul_count`]).
//!
//! * [`eap5g`]: the EAP-5G packet envelope between UE and N3IWF/TNGF (**verify**: TS 24.502 is not local).
//! * [`ikev2`]: the IKEv2 AUTH payload value of RFC 7296 §2.15 / §2.16 from KN3IWF (MSK) or KTIPSec (PSK) (**verify**: RFC 7296 is not
//!   vendored).

use sec_core::secret_newtype;
use sec_eps::eap_aka_prime::Msk;

use crate::{
    annex_a::{kft, kn3iwf, ktipsec, ktnap, ktngf, ktwif_n5cw, kwagf, kwagf_aun3},
    keys::{Kamf, Kft, Kn3iwf, Ktipsec, Ktnap, Ktngf, Ktwif, Kwagf},
};

pub mod eap5g;
pub mod ikev2;

secret_newtype!(
    Pmk,
    32,
    "A 256-bit IEEE 802.11 pairwise master key handed to a WLAN: the first 256 bits of an AUN3 device's MSK (7B.7.2) or its KWAGF (7B.7.3). KTNAP is a PMK too (7A.2.1.1 step 11)."
);

/// The NAS connection identifier of non-3GPP access, used as BEARER in the NAS algorithms and in the NAS COUNT bookkeeping (6.4.2.2).
pub use crate::hierarchy::NAS_CONNECTION_NON_3GPP;

/// The uplink NAS COUNT for the first integrity check of a registration over non-3GPP access (7.2.1 steps 5 and 7, 7B.2 steps 3 and
/// 5): 0 if the UE is already registered to this AMF over 3GPP access and this is the first non-3GPP NAS message; otherwise the
/// existing non-3GPP specific COUNT.
pub fn non_3gpp_ul_count(
    first_message_after_3gpp_registration: bool,
    existing_non_3gpp_count: u32,
) -> u32 {
    if first_message_after_3gpp_registration {
        0
    } else {
        existing_non_3gpp_count
    }
}

/// The keys of the trusted access with a TNGF (UE side and TNGF side derive the same ones).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TngfKeys {
    /// KTNGF as received from the AMF.
    pub ktngf: Ktngf,
    /// A.22 usage 0x01: the IKEv2 pre-shared key.
    pub ktipsec: Ktipsec,
    /// A.22 usage 0x02: the TNAP key, the 802.11 PMK.
    pub ktnap: Ktnap,
    /// A.22 usage 0x03: the root key for 802.11 Fast BSS Transition.
    pub kft: Kft,
}

/// The keys of the trusted access of an N5CW device with a TWIF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwifKeys {
    /// KTWIF (uplink NAS COUNT 0).
    pub ktwif: Ktwif,
    /// KTNAP, the 802.11 PMK.
    pub ktnap: Ktnap,
    /// KFT.
    pub kft: Kft,
}

/// 7.2.1 step 12: KN3IWF for the untrusted access, from the uplink NAS COUNT of connection 0x02 in the NAS Security Mode Complete.
pub fn untrusted_access(kamf: &Kamf, ul_nas_count: u32) -> Kn3iwf {
    kn3iwf(kamf, ul_nas_count)
}

/// 7A.2.1, 7A.2.3: KTNGF and the keys the TNGF derives from it.
pub fn trusted_tngf(kamf: &Kamf, ul_nas_count: u32) -> TngfKeys {
    let k = ktngf(kamf, ul_nas_count);
    TngfKeys {
        ktipsec: ktipsec(&k),
        ktnap: ktnap(&k),
        kft: kft(&k),
        ktngf: k,
    }
}

/// 7A.2.4: KTWIF of an N5CW device (uplink COUNT 0) and its KTNAP and KFT. A fresh primary authentication must precede this
/// (7A.2.4.1 NOTE 1: the KAMF is refreshed to avoid key stream reuse).
pub fn trusted_twif_n5cw(kamf: &Kamf) -> TwifKeys {
    let k = ktwif_n5cw(kamf);
    TwifKeys {
        ktnap: ktnap(&k),
        kft: kft(&k),
        ktwif: k,
    }
}

/// 7B.2: KWAGF for a 5G-RG behind a W-AGF (A.9, uplink COUNT of connection 0x02). Its use between the 5G-RG and the W-AGF is "out of the
/// scope of 3GPP".
pub fn wireline(kamf: &Kamf, ul_nas_count: u32) -> Kwagf {
    kwagf(kamf, ul_nas_count)
}

/// 7B.7.3: for an AUN3 device with the 5G key hierarchy KWAGF is derived with uplink COUNT 0 and used as the WLAN PMK.
pub fn aun3_with_hierarchy(kamf: &Kamf) -> (Kwagf, Pmk) {
    let k = kwagf_aun3(kamf);
    let pmk = Pmk::new(*k.expose());
    (k, pmk)
}

/// 7B.7.2: for an AUN3 device without the 5G key hierarchy the first 256 bits of the EAP-AKA' MSK are the PMK (steps 16 and 20).
pub fn aun3_without_hierarchy(msk: &Msk) -> Pmk {
    let mut pmk = [0u8; 32];
    pmk.copy_from_slice(&msk.expose()[..32]);
    Pmk::new(pmk)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts() {
        assert_eq!(non_3gpp_ul_count(true, 77), 0);
        assert_eq!(non_3gpp_ul_count(false, 77), 77);
    }

    #[test]
    fn hierarchy_is_consistent() {
        let kamf = Kamf::new([3; 32]);
        let t = trusted_tngf(&kamf, 5);
        assert_eq!(t.ktngf, ktngf(&kamf, 5));
        assert_eq!(t.ktnap, ktnap(&t.ktngf));
        // the keys are distinct, as the usage type separates them
        assert_ne!(t.ktipsec.expose(), t.ktnap.expose());
        assert_ne!(t.ktnap.expose(), t.kft.expose());
        // N5CW: COUNT 0, so KTWIF equals the generic KTWIF at count 0
        let w = trusted_twif_n5cw(&kamf);
        assert_eq!(w.ktwif, crate::annex_a::ktwif(&kamf, 0));
        // untrusted access and trusted access with the same count give the same octets (the names differ, not the derivation)
        assert_eq!(untrusted_access(&kamf, 5).expose(), t.ktngf.expose());
        let (kw, pmk) = aun3_with_hierarchy(&kamf);
        assert_eq!(pmk.expose(), kw.expose());
        assert_eq!(kw, crate::annex_a::kwagf(&kamf, 0));
        let msk = Msk::new([9; 64]);
        assert_eq!(aun3_without_hierarchy(&msk).expose(), &[9; 32]);
    }
}
