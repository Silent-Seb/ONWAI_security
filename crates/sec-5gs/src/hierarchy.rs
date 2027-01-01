//! NAS COUNT helpers and the AMF / UE view of the KgNB, NH and NCC chain (TS 33.501 clauses 6.4.3.1, 6.9.2).

use crate::{
    Error,
    annex_a::{RanTarget, kgnb, kng_ran_star, nh_initial, nh_next},
    keys::{Kamf, Kgnb, Nh},
};

/// The NAS connection identifier used as the BEARER input of the NAS algorithms for 3GPP access (6.4.2.2).
pub const NAS_CONNECTION_3GPP: u8 = 0x01;
/// The NAS connection identifier for non-3GPP access (6.4.2.2).
pub const NAS_CONNECTION_NON_3GPP: u8 = 0x02;

/// The 24-bit NAS COUNT: `NAS OVERFLOW (16 bits) ‖ NAS SQN (8 bits)`; the algorithm COUNT input is `0x00 ‖ NAS COUNT` (6.4.3.1).
pub fn nas_count(overflow: u16, sqn: u8) -> u32 {
    u32::from(overflow) << 8 | u32::from(sqn)
}

/// Splits a NAS COUNT into `(overflow, sqn)`; `None` if the top octet is not zero.
pub fn split_nas_count(count: u32) -> Option<(u16, u8)> {
    (count >> 24 == 0).then_some(((count >> 8) as u16, count as u8))
}

/// NCC is a 3-bit value in NGAP (0..=7, TS 38.413) and wraps: it is the 3 least significant bits of the NH derivation counter (TS 33.501).
const NCC_MODULUS: u8 = 8;

/// The AMF's and the UE's view of the AS key chain of one KAMF.
///
/// * At setup (6.9.2.1, 6.9.2.2): KgNB = A.9(KAMF, uplink NAS COUNT) with NCC 0 and NH = A.10(KAMF, KgNB) with NCC 1. The AMF never
///   sends this first NH to the gNB.
/// * The **AMF** calls [`next_hop`](Self::next_hop) at every path switch or N2 handover for a fresh `{NH, NCC}`.
/// * The **UE** calls [`handover`](Self::handover) with the target, PCI, frequency and the NCC of the handover command (6.9.2.3.4):
///   horizontal derivation from the current KgNB if the NCC equals its own, otherwise it first advances its NH to that NCC.
#[derive(Debug, Clone)]
pub struct AsKeyChain {
    kamf: Kamf,
    kgnb: Kgnb,
    kgnb_ncc: u8,
    nh: Nh,
    nh_ncc: u8,
}

impl AsKeyChain {
    /// Sets up the chain for a fresh KgNB derived with `ul_nas_count`.
    pub fn new(kamf: Kamf, ul_nas_count: u32) -> Self {
        let kgnb = kgnb(&kamf, ul_nas_count);
        Self::from_kgnb(kamf, kgnb)
    }

    /// Sets up the chain around a KgNB that was derived elsewhere: NCC 0 for the KgNB and NH = A.10(KAMF, KgNB) with NCC 1. This
    /// is what the AMF and the UE do for a "temporary" KgNB, for example after horizontal KAMF derivation or from a mapped KAMF'
    /// (6.9.2.3.3, 8.4: the KgNB is used as the `{NH, NCC = 0}` pair).
    pub fn from_kgnb(kamf: Kamf, kgnb: Kgnb) -> Self {
        let nh = nh_initial(&kamf, &kgnb);
        Self {
            kamf,
            kgnb,
            kgnb_ncc: 0,
            nh,
            nh_ncc: 1,
        }
    }

    /// The active KgNB (KeNB for an ng-eNB).
    pub fn kgnb(&self) -> &Kgnb {
        &self.kgnb
    }

    /// The NCC associated with the active KgNB.
    pub fn kgnb_ncc(&self) -> u8 {
        self.kgnb_ncc
    }

    /// The current NH and its NCC.
    pub fn nh(&self) -> (&Nh, u8) {
        (&self.nh, self.nh_ncc)
    }

    /// Advances the NH chain by one step and returns the fresh `{NH, NCC}`.
    pub fn next_hop(&mut self) -> (&Nh, u8) {
        self.nh = nh_next(&self.kamf, &self.nh);
        self.nh_ncc = (self.nh_ncc + 1) % NCC_MODULUS;
        (&self.nh, self.nh_ncc)
    }

    /// The UE side of a handover or an RRC_INACTIVE to RRC_CONNECTED transition (6.9.2.3.4, 6.8.2.1). Returns the KgNB now in use.
    pub fn handover(
        &mut self,
        target: RanTarget,
        pci: u16,
        freq_dl: u32,
        ncc: u8,
    ) -> Result<&Kgnb, Error> {
        if ncc >= NCC_MODULUS {
            return Err(Error::InvalidParameter("NCC must be 0..=7"));
        }
        let star = if ncc == self.kgnb_ncc {
            kng_ran_star(self.kgnb.expose(), target, pci, freq_dl)?
        } else {
            while self.nh_ncc != ncc {
                self.next_hop();
            }
            kng_ran_star(self.nh.expose(), target, pci, freq_dl)?
        };
        self.kgnb = star.into_kgnb();
        self.kgnb_ncc = ncc;
        Ok(&self.kgnb)
    }
}
