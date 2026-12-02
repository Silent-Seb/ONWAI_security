//! Interworking between 5GS and EPS: mapping of security contexts (TS 33.501 clause 8.6) and the key handling of the N26
//! procedures of clauses 8.2-8.5.
//!
//! * **5G → EPS** (8.6.1): K'ASME = A.14 from KAMF, with the *uplink* NAS COUNT of the TAU or Attach request in idle mode mobility
//!   (FC 0x73) and the *downlink* NAS COUNT in handover (FC 0x74). The eKSI keeps the ngKSI value and is typed "mapped". The EPS
//!   NAS COUNTs are those of the current 5G context. In a handover the AMF also derives the initial KeNB (TS 33.401 A.3 with the
//!   uplink COUNT fixed to 2³²−1) and NH twice, so the target MME receives `{NH, NCC = 2}` (8.3 step 2).
//! * **EPS → 5G** (8.6.2): KAMF' = A.15.1 from KASME and the uplink EPS NAS COUNT of the TAU request (idle, FC 0x75) or A.15.2 from
//!   KASME and the NH (handover, FC 0x76). The ngKSI keeps the eKSI value, typed "mapped"; the 5G NAS COUNTs are 0. In a handover the
//!   AMF takes the temporary KgNB = A.9(KAMF', 2³²−1) as `{NH, NCC = 0}` (8.4 step 3) and the next NH (NCC 1) from it.
//!
//! The functions are pure: the AMF and the UE call the same derivation with their own copies of the inputs. Which NAS algorithms
//! are used is the caller's decision (the EPS algorithms signalled by the AMF in the 5G NAS SMC for 5G → EPS, 8.6.1; the AMF's own
//! selection for EPS → 5G, 8.4 step 3).

use sec_ciphers::{CipherAlg, IntegrityAlg};
use sec_eps::{
    hierarchy::AsKeyChain as EpsAsKeyChain,
    keys::{Kasme, Kenb, Nh as EpsNh},
};

use crate::{
    Error,
    annex_a::{MobilityKind, kamf_from_kasme_handover, kamf_from_kasme_idle, kasme_prime},
    hierarchy::AsKeyChain,
    keys::{Kamf, Kgnb},
    nas_container::{KeySetType, N1ToS1Container, NgKsi, S1ToN1Container},
};

/// The EPS NAS key set identifier eKSI (value 0..=6 and type): the same layout as [`NgKsi`].
pub type Eksi = NgKsi;

/// The uplink NAS COUNT used for the initial KeNB / KgNB of a mapped context: 2³²−1 (8.3 step 2, 8.4 step 3). It is never used as a
/// real NAS COUNT.
pub const MAPPED_KEY_UL_COUNT: u32 = u32::MAX;

const NAS_COUNT_LIMIT: u32 = 1 << 24;

/// A mapped EPS NAS security context (8.6.1).
#[derive(Debug, Clone)]
pub struct MappedEps {
    /// K'ASME, used as KASME.
    pub kasme: Kasme,
    /// The ngKSI value with type "mapped".
    pub eksi: Eksi,
    /// Uplink EPS NAS COUNT: the uplink 5G NAS COUNT of the current 5G context.
    pub ul_count: u32,
    /// Downlink EPS NAS COUNT: the downlink 5G NAS COUNT of the current 5G context.
    pub dl_count: u32,
}

/// 8.6.1, idle mode mobility (8.5): K'ASME from the uplink NAS COUNT of the TAU / Attach request. `ul_count` and `dl_count` are the
/// 5G context's NAS COUNTs that become the EPS COUNTs; `tau_ul_count` is the COUNT the request was protected with.
pub fn map_to_eps_idle(
    kamf: &Kamf,
    ngksi: NgKsi,
    tau_ul_count: u32,
    ul_count: u32,
    dl_count: u32,
) -> Result<MappedEps, Error> {
    Ok(MappedEps {
        kasme: kasme_prime(kamf, MobilityKind::Idle, tau_ul_count),
        eksi: NgKsi::mapped_from_eksi(ngksi.value)?,
        ul_count,
        dl_count,
    })
}

/// What the AMF hands to the target MME in a 5GS → EPS handover and what the UE derives from the handover command (8.3).
#[derive(Debug, Clone)]
pub struct HandoverToEps {
    /// The mapped EPS context; its downlink COUNT is the one used in the derivation.
    pub mapped: MappedEps,
    /// The initial KeNB: A.3 of TS 33.401 with the uplink COUNT 2³²−1.
    pub kenb: Kenb,
    /// NH after two derivations.
    pub nh: EpsNh,
    /// 2.
    pub ncc: u8,
    /// The N1 mode to S1 mode container with the 8 LSB of the downlink COUNT.
    pub container: N1ToS1Container,
    /// The AMF increments its downlink NAS COUNT by one after the derivation.
    pub amf_dl_count_after: u32,
}

/// 8.3 step 2 (AMF) and step 9 (UE with the estimated downlink COUNT): the mapped context, KeNB and `{NH, NCC = 2}`.
pub fn handover_to_eps(
    kamf: &Kamf,
    ngksi: NgKsi,
    ul_count: u32,
    dl_count: u32,
) -> Result<HandoverToEps, Error> {
    let kasme = kasme_prime(kamf, MobilityKind::Handover, dl_count);
    let mut chain = EpsAsKeyChain::new(kasme.clone(), MAPPED_KEY_UL_COUNT);
    let kenb = chain.kenb().clone();
    chain.next_hop(); // NH with NCC 2: A.4 is applied twice (NCC 1 is the first, NCC 2 the second)
    let (nh, ncc) = {
        let (nh, ncc) = chain.nh();
        (nh.clone(), ncc)
    };
    Ok(HandoverToEps {
        mapped: MappedEps {
            kasme,
            eksi: NgKsi::mapped_from_eksi(ngksi.value)?,
            ul_count,
            dl_count,
        },
        kenb,
        nh,
        ncc,
        container: N1ToS1Container::new(dl_count),
        amf_dl_count_after: dl_count.wrapping_add(1),
    })
}

/// The UE's estimate of the downlink NAS COUNT from the 8 least significant bits in the handover command (8.3): the smallest 24-bit
/// COUNT greater than the stored one whose low octet is `lsb`.
pub fn estimate_dl_count(stored: u32, lsb: u8) -> Result<u32, Error> {
    if stored >= NAS_COUNT_LIMIT {
        return Err(Error::InvalidParameter("NAS COUNT is 24 bits"));
    }
    let mut c = (stored & !0xFF) | u32::from(lsb);
    if c <= stored {
        c += 0x100;
    }
    if c >= NAS_COUNT_LIMIT {
        return Err(Error::NotFresh(
            "downlink NAS COUNT (no larger value fits 24 bits)",
        ));
    }
    Ok(c)
}

/// 8.3, UE: from the stored downlink COUNT and the 8 LSB of the command, derive the same mapped context as the AMF. The caller sets
/// its stored 5G downlink COUNT to `mapped.dl_count` afterwards.
pub fn ue_handover_to_eps(
    kamf: &Kamf,
    ngksi: NgKsi,
    ul_count: u32,
    stored_dl_count: u32,
    received: N1ToS1Container,
) -> Result<HandoverToEps, Error> {
    let estimated = estimate_dl_count(stored_dl_count, received.sn)?;
    handover_to_eps(kamf, ngksi, ul_count, estimated)
}

/// A mapped 5G NAS security context (8.6.2).
#[derive(Debug, Clone)]
pub struct MappedFiveG {
    /// KAMF', used as KAMF.
    pub kamf: Kamf,
    /// The eKSI value with type "mapped".
    pub ngksi: NgKsi,
    /// Uplink 5G NAS COUNT: 0.
    pub ul_count: u32,
    /// Downlink 5G NAS COUNT: 0.
    pub dl_count: u32,
}

/// 8.6.2, idle mode mobility (8.2): KAMF' from KASME and the uplink EPS NAS COUNT of the TAU request inside the Registration Request.
pub fn map_to_5g_idle(kasme: &Kasme, eksi: Eksi, tau_ul_count: u32) -> Result<MappedFiveG, Error> {
    Ok(MappedFiveG {
        kamf: kamf_from_kasme_idle(kasme, tau_ul_count),
        ngksi: NgKsi::mapped_from_eksi(eksi.value)?,
        ul_count: 0,
        dl_count: 0,
    })
}

/// The target AMF's and the UE's result of an EPS → 5GS handover (8.4).
#[derive(Debug, Clone)]
pub struct HandoverTo5g {
    /// The mapped 5G context.
    pub mapped: MappedFiveG,
    /// The NCC of the NH that KAMF' was derived from (the one the source MME sent), for the container.
    pub source_ncc: u8,
    /// The temporary KgNB `{NH = KgNB, NCC = 0}` for the target gNB, and the NH with NCC 1 (the AMF stores it).
    pub chain: AsKeyChain,
}

/// 8.4 step 3 (target AMF): KAMF' from KASME and the NH of the source MME's context (`nh_ncc` is its NCC), the temporary KgNB from
/// KAMF' and the uplink COUNT 2³²−1, and the NH chain for the target gNB.
pub fn handover_to_5g(
    kasme: &Kasme,
    eksi: Eksi,
    nh: &EpsNh,
    nh_ncc: u8,
) -> Result<HandoverTo5g, Error> {
    if nh_ncc > 7 {
        return Err(Error::InvalidParameter("NCC must be 0..=7"));
    }
    let kamf = kamf_from_kasme_handover(kasme, nh);
    let chain = AsKeyChain::new(kamf.clone(), MAPPED_KEY_UL_COUNT);
    Ok(HandoverTo5g {
        mapped: MappedFiveG {
            kamf,
            ngksi: NgKsi::mapped_from_eksi(eksi.value)?,
            ul_count: 0,
            dl_count: 0,
        },
        source_ncc: nh_ncc,
        chain,
    })
}

impl HandoverTo5g {
    /// The temporary KgNB the target gNB receives as `{NH, NCC = 0}`.
    pub fn temporary_kgnb(&self) -> &Kgnb {
        self.chain.kgnb()
    }

    /// The S1 mode to N1 mode container for the UE (8.4 step 3): MAC with the mapped KNASint, the selected algorithms, the NCC of the
    /// source NH and the ngKSI.
    pub fn container(&self, enc: CipherAlg, int: IntegrityAlg) -> Result<S1ToN1Container, Error> {
        let keys = self.mapped.kamf.nas_keys(enc, int);
        S1ToN1Container::build(&keys.int, enc, int, self.source_ncc, self.mapped.ngksi)
    }
}

/// 8.4 step 8 (UE): derives the mapped context the AMF built and checks the container MAC. `eps_chain` is the UE's EPS key chain
/// (its NH is advanced to the NCC in the container); `kasme` and `eksi` identify the EPS context. On a MAC failure nothing may be
/// kept: the caller continues with its existing contexts.
pub fn ue_handover_to_5g(
    kasme: &Kasme,
    eksi: Eksi,
    eps_chain: &mut EpsAsKeyChain,
    container_value: &[u8],
) -> Result<HandoverTo5g, Error> {
    let c = S1ToN1Container::parse(container_value)?;
    if c.ngksi != NgKsi::mapped_from_eksi(eksi.value)? || c.ngksi.ty != KeySetType::Mapped {
        return Err(Error::Procedure(
            "the container's ngKSI must carry the eKSI value as a mapped context",
        ));
    }
    while eps_chain.nh().1 != c.ncc {
        eps_chain.next_hop(); // the NCC counts modulo 8, so this ends after at most 7 steps
    }
    let nh = eps_chain.nh().0.clone();
    let result = handover_to_5g(kasme, eksi, &nh, c.ncc)?;
    let keys = result.mapped.kamf.nas_keys(c.enc, c.int);
    S1ToN1Container::verify_bytes(container_value, &keys.int)?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dl_count_estimation() {
        assert_eq!(estimate_dl_count(0x0000_00FE, 0xFF).unwrap(), 0xFF);
        assert_eq!(estimate_dl_count(0x0000_00FF, 0x00).unwrap(), 0x100);
        assert_eq!(estimate_dl_count(0x0000_0105, 0x05).unwrap(), 0x205);
        assert_eq!(estimate_dl_count(0x0000_0105, 0x06).unwrap(), 0x106);
        assert_eq!(estimate_dl_count(0, 0).unwrap(), 0x100); // must be greater than the stored one
        assert!(estimate_dl_count(0x00FF_FFFF, 0x10).is_err());
        assert!(estimate_dl_count(0x0100_0000, 0).is_err());
    }
}
