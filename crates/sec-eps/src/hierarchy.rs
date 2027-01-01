//! NAS COUNT helpers and the AS key chain with NH/NCC (TS 33.401 clauses 7.2.6, 7.2.8, 8.1.1).

use crate::{
    Error,
    annex_a::{kenb, kenb_star, nh_initial, nh_next},
    keys::{Kasme, Kenb, Nh},
};

/// The NAS COUNT: `0x00 ‖ NAS OVERFLOW (16 bits) ‖ NAS SQN (8 bits)` (8.1.1).
pub fn nas_count(overflow: u16, sqn: u8) -> u32 {
    u32::from(overflow) << 8 | u32::from(sqn)
}

/// Splits a NAS COUNT into `(overflow, sqn)`; `None` if the top octet is not zero (not a valid EPS NAS COUNT).
pub fn split_nas_count(count: u32) -> Option<(u16, u8)> {
    (count >> 24 == 0).then_some(((count >> 8) as u16, count as u8))
}

/// The BEARER input of the NAS algorithms: the constant 0 (8.1.1).
pub const NAS_BEARER: u8 = 0;

/// The NH chaining counter is a 3-bit value (0..=7) and wraps: it is the 3 least significant bits of the NH derivation counter (TS 33.401 7.2.2).
const NCC_MODULUS: u8 = 8;

/// The MME's and the UE's view of the AS key chain of one KASME: the active KeNB with its NCC and the NH chain.
///
/// * At setup (7.2.6.2): KeNB = A.3(KASME, uplink NAS COUNT) with NCC 0, and NH = A.4(KASME, KeNB) with NCC 1. The MME never sends
///   this first NH to the eNB; it only starts the chain.
/// * The **MME** calls [`next_hop`](Self::next_hop) for every handover: it increases NCC and returns the fresh `{NH, NCC}`.
/// * The **UE** calls [`handover`](Self::handover) with the target PCI, the target EARFCN-DL and the NCC of the handover command
///   (7.2.8.4.4): horizontal derivation if the NCC equals that of the current KeNB, otherwise it first synchronises its NH.
#[derive(Debug, Clone)]
pub struct AsKeyChain {
    kasme: Kasme,
    kenb: Kenb,
    kenb_ncc: u8,
    nh: Nh,
    nh_ncc: u8,
}

impl AsKeyChain {
    /// Sets up the chain for a fresh KeNB derived with `ul_nas_count`.
    pub fn new(kasme: Kasme, ul_nas_count: u32) -> Self {
        let kenb = kenb(&kasme, ul_nas_count);
        let nh = nh_initial(&kasme, &kenb);
        Self {
            kasme,
            kenb,
            kenb_ncc: 0,
            nh,
            nh_ncc: 1,
        }
    }

    /// The active KeNB.
    pub fn kenb(&self) -> &Kenb {
        &self.kenb
    }

    /// The NCC associated with the active KeNB.
    pub fn kenb_ncc(&self) -> u8 {
        self.kenb_ncc
    }

    /// The current NH and its NCC.
    pub fn nh(&self) -> (&Nh, u8) {
        (&self.nh, self.nh_ncc)
    }

    /// Advances the NH chain by one step (A.4 with the previous NH as SYNC-input) and returns the fresh `{NH, NCC}`.
    pub fn next_hop(&mut self) -> (&Nh, u8) {
        self.nh = nh_next(&self.kasme, &self.nh);
        self.nh_ncc = (self.nh_ncc + 1) % NCC_MODULUS;
        (&self.nh, self.nh_ncc)
    }

    /// The UE side of a handover (7.2.8.4.4). Returns the KeNB now in use; the chain state moves to it.
    pub fn handover(&mut self, pci: u16, earfcn_dl: u32, ncc: u8) -> Result<&Kenb, Error> {
        if ncc >= NCC_MODULUS {
            return Err(Error::InvalidParameter("NCC must be 0..=7"));
        }
        let star = if ncc == self.kenb_ncc {
            kenb_star(self.kenb.expose(), pci, earfcn_dl)?
        } else {
            while self.nh_ncc != ncc {
                self.next_hop();
            }
            kenb_star(self.nh.expose(), pci, earfcn_dl)?
        };
        self.kenb = star.into_kenb();
        self.kenb_ncc = ncc;
        Ok(&self.kenb)
    }
}
