//! Key handling in 5GS mobility (TS 33.501 clauses 6.9.2.3.3, 6.9.2.3.4, 6.9.3, 6.9.4.3/6.9.4.4).
//!
//! Three procedures, each as pure functions on small context structs so the source AMF, the target AMF and the UE can be run side
//! by side in a test (the AMF and UE sides call the same derivations with their own copies):
//!
//! * **N2 handover, source AMF** ([`SourceAmf::n2_handover`], 6.9.2.3.3): one of three ways to give the target AMF a key and a
//!   `{NH, NCC}` pair: unchanged KAMF with a fresh NH; a KAMF the AS context is not yet synchronised with (`keyAmfChangeInd`);
//!   or a horizontally derived KAMF' (A.13, DIRECTION 1, downlink NAS COUNT; `keyAmfHDerivationInd`, which implies the change
//!   indicator). For the last two the KgNB is the `{NH, NCC = 0}` pair and, for the horizontal case, is derived with the uplink
//!   NAS COUNT 2³²−1.
//! * **N2 handover, target AMF** ([`target_amf_n2`]) builds the Intra N1 mode NAS container (see [`crate::nas_container`]) and
//!   the `{NH, NCC}` for the target gNB; **the UE** ([`ue_n2_handover`], 6.9.2.3.4) verifies it, derives the new context and the
//!   KNG-RAN* for the target cell. A failed verification leaves the UE's contexts untouched (the function returns new values
//!   instead of changing the old ones).
//! * **Mobility registration update** ([`source_amf_registration`], [`NasContext::horizontal`], 6.9.3, also the NAS key refresh
//!   of 6.9.4.3): KAMF' = A.13 (DIRECTION 0, the uplink NAS COUNT of the Registration Request), the same ngKSI, NAS COUNTs reset
//!   to zero, new NAS keys and a new initial KgNB with NCC 0 from the uplink COUNT of the NAS Security Mode Complete.

use sec_ciphers::{CipherAlg, IntegrityAlg};

use crate::{
    Error,
    annex_a::{MobilityKind, NasKeys, RanTarget, kamf_prime, kgnb, nh_next},
    hierarchy::AsKeyChain,
    interworking::{MAPPED_KEY_UL_COUNT, estimate_dl_count},
    keys::{Kamf, Kgnb, Nh},
    nas_container::{IntraN1Container, NgKsi},
};

/// A 5G NAS security context as the AMF and the UE hold it.
#[derive(Debug, Clone)]
pub struct NasContext {
    /// The active KAMF.
    pub kamf: Kamf,
    /// Its key set identifier.
    pub ngksi: NgKsi,
    /// Uplink NAS COUNT (24 bits).
    pub ul_count: u32,
    /// Downlink NAS COUNT (24 bits).
    pub dl_count: u32,
    /// Selected NAS ciphering algorithm.
    pub enc: CipherAlg,
    /// Selected NAS integrity algorithm.
    pub int: IntegrityAlg,
}

impl NasContext {
    /// KNASenc and KNASint for the selected algorithms (A.8).
    pub fn nas_keys(&self) -> NasKeys {
        self.kamf.nas_keys(self.enc, self.int)
    }

    /// Horizontal KAMF derivation at a mobility registration update or key refresh (6.9.3, 6.9.4.3): KAMF' = A.13 with the
    /// uplink NAS COUNT of the initial NAS message; the ngKSI is unchanged; both NAS COUNTs restart at 0; NAS keys follow from the
    /// (possibly new) algorithms. The AMF and the UE both call this.
    pub fn horizontal(
        &self,
        ul_count_of_request: u32,
        enc: CipherAlg,
        int: IntegrityAlg,
    ) -> NasContext {
        NasContext {
            kamf: kamf_prime(&self.kamf, MobilityKind::Idle, ul_count_of_request),
            ngksi: self.ngksi,
            ul_count: 0,
            dl_count: 0,
            enc,
            int,
        }
    }

    /// A new initial KgNB with NCC 0 and the NH chain behind it (A.9, A.10), from the uplink COUNT of the most recent NAS Security
    /// Mode Complete message (6.9.2.2, 6.9.4.4).
    pub fn as_chain(&self, ul_count_of_smc_complete: u32) -> AsKeyChain {
        AsKeyChain::new(self.kamf.clone(), ul_count_of_smc_complete)
    }
}

/// What the source AMF does with the KAMF at an N2 handover.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum N2KeyHandling {
    /// The active KAMF stays and the AS context is in sync: a fresh `{NH, NCC}` from the chain.
    Unchanged,
    /// A new KAMF was activated by NAS SMC but the AS context was not re-keyed yet: `keyAmfChangeInd`; the KgNB for the new KAMF
    /// and the uplink COUNT of that SMC goes as `{NH, NCC = 0}`.
    AsRekeyRequired {
        /// The uplink NAS COUNT of the last successful NAS Security Mode Complete.
        ul_count_of_last_smc: u32,
    },
    /// Local policy: horizontal derivation of KAMF' (A.13, handover), with `keyAmfChangeInd` and `keyAmfHDerivationInd`.
    Horizontal,
}

/// The security parameters of the Namf_Communication_CreateUEContext Request (6.9.2.3.3).
#[derive(Debug, Clone)]
pub struct N2Transfer {
    /// The KAMF to use (the horizontally derived one for [`N2KeyHandling::Horizontal`]).
    pub kamf: Kamf,
    /// The ngKSI of that KAMF (unchanged in the horizontal case).
    pub ngksi: NgKsi,
    /// Uplink NAS COUNT of the context.
    pub ul_count: u32,
    /// Downlink NAS COUNT of the context; in the horizontal case the value used in the derivation.
    pub dl_count: u32,
    /// NH, or the new KgNB when `ncc` is 0.
    pub nh: Nh,
    /// NCC of `nh`.
    pub ncc: u8,
    /// `keyAmfChangeInd`: the AS key must be re-keyed.
    pub key_amf_change_ind: bool,
    /// `keyAmfHDerivationInd`: the KAMF was derived horizontally.
    pub key_amf_h_derivation_ind: bool,
}

/// The source AMF's state for one UE.
#[derive(Debug, Clone)]
pub struct SourceAmf {
    /// The active NAS context.
    pub context: NasContext,
    /// The NH chain of its AS context.
    pub chain: AsKeyChain,
}

impl SourceAmf {
    /// 6.9.2.3.3, source AMF side. The AMF increments its downlink COUNT by one after sending (also done here, after the values
    /// for the transfer were taken).
    pub fn n2_handover(&mut self, handling: N2KeyHandling) -> N2Transfer {
        let c = &self.context;
        let transfer = match handling {
            N2KeyHandling::Unchanged => {
                let (nh, ncc) = {
                    let (nh, ncc) = self.chain.next_hop();
                    (nh.clone(), ncc)
                };
                N2Transfer {
                    kamf: c.kamf.clone(),
                    ngksi: c.ngksi,
                    ul_count: c.ul_count,
                    dl_count: c.dl_count,
                    nh,
                    ncc,
                    key_amf_change_ind: false,
                    key_amf_h_derivation_ind: false,
                }
            }
            N2KeyHandling::AsRekeyRequired {
                ul_count_of_last_smc,
            } => N2Transfer {
                kamf: c.kamf.clone(),
                ngksi: c.ngksi,
                ul_count: c.ul_count,
                dl_count: c.dl_count,
                nh: Nh::new(*kgnb(&c.kamf, ul_count_of_last_smc).expose()),
                ncc: 0,
                key_amf_change_ind: true,
                key_amf_h_derivation_ind: false,
            },
            N2KeyHandling::Horizontal => {
                let kamf = kamf_prime(&c.kamf, MobilityKind::Handover, c.dl_count);
                let kg = kgnb(&kamf, MAPPED_KEY_UL_COUNT);
                N2Transfer {
                    nh: Nh::new(*kg.expose()),
                    kamf,
                    ngksi: c.ngksi,
                    ul_count: c.ul_count,
                    dl_count: c.dl_count,
                    ncc: 0,
                    key_amf_change_ind: true,
                    key_amf_h_derivation_ind: true,
                }
            }
        };
        self.context.dl_count = self.context.dl_count.wrapping_add(1);
        transfer
    }
}

/// What the target AMF sends the target gNB / ng-eNB in the NGAP Handover Request.
#[derive(Debug, Clone)]
pub struct ToTargetRan {
    /// The `{NH, NCC}` pair the RAN derives KNG-RAN* from.
    pub nh: Nh,
    /// Its NCC.
    pub ncc: u8,
    /// The New Security Context Indicator: set when `keyAmfChangeInd` was received.
    pub nsci: bool,
}

/// The target AMF's result (6.9.2.3.3).
#[derive(Debug, Clone)]
pub struct TargetN2 {
    /// The target AMF's NAS context after the handover (DL COUNT already incremented after creating the container).
    pub context: NasContext,
    /// The Intra N1 mode container, present when the KAMF changed or the algorithms changed.
    pub container: Option<IntraN1Container>,
    /// For the target RAN.
    pub to_ran: ToTargetRan,
    /// The `{NH, NCC}` the target AMF stores for later handovers: NCC 1 and A.10 of the received KgNB after a KAMF change,
    /// otherwise the pair it received.
    pub stored_nh: Nh,
    /// NCC of `stored_nh`.
    pub stored_ncc: u8,
}

/// 6.9.2.3.3, target AMF. `enc` and `int` are the algorithms it selects; `algs_changed` says they differ from the source AMF's.
pub fn target_amf_n2(
    t: &N2Transfer,
    enc: CipherAlg,
    int: IntegrityAlg,
    algs_changed: bool,
) -> Result<TargetN2, Error> {
    if t.key_amf_h_derivation_ind && !t.key_amf_change_ind {
        return Err(Error::Procedure(
            "keyAmfHDerivationInd implies keyAmfChangeInd",
        ));
    }
    let mut context = NasContext {
        kamf: t.kamf.clone(),
        ngksi: t.ngksi,
        ul_count: t.ul_count,
        dl_count: t.dl_count,
        enc,
        int,
    };
    let container = if t.key_amf_h_derivation_ind || algs_changed {
        if t.key_amf_h_derivation_ind {
            context.ul_count = 0;
            context.dl_count = 0;
        }
        let keys = context.nas_keys();
        let c = IntraN1Container::build(
            &keys.int,
            enc,
            int,
            t.key_amf_h_derivation_ind,
            context.ngksi,
            t.dl_count,
        )?;
        // the container carries the received downlink COUNT; the AMF increments its own afterwards
        context.dl_count = context.dl_count.wrapping_add(1);
        Some(c)
    } else {
        None
    };
    let (stored_nh, stored_ncc) = if t.key_amf_change_ind {
        let chain = AsKeyChain::from_kgnb(t.kamf.clone(), Kgnb::new(*t.nh.expose()));
        let (nh, ncc) = chain.nh();
        (nh.clone(), ncc)
    } else {
        (t.nh.clone(), t.ncc)
    };
    Ok(TargetN2 {
        context,
        container,
        to_ran: ToTargetRan {
            nh: t.nh.clone(),
            ncc: t.ncc,
            nsci: t.key_amf_change_ind,
        },
        stored_nh,
        stored_ncc,
    })
}

/// The UE's new state after a handover command.
#[derive(Debug, Clone)]
pub struct UeHandover {
    /// The NAS context to use from now on.
    pub context: NasContext,
    /// The AS key chain, its KgNB being the KNG-RAN* of the target cell.
    pub chain: AsKeyChain,
}

/// 6.9.2.3.4, UE. `container` is the Intra N1 container of the command (if any), `ncc` the NCC and `key_set_change_indicator` the
/// RRC flag of the same name; `last_smc_ul_count` is the uplink COUNT of the most recent NAS Security Mode Complete (used when
/// the AS key is re-keyed without a KAMF change, 6.9.4.4). Returns the new state; on any error the caller keeps its old state.
#[allow(clippy::too_many_arguments)]
pub fn ue_n2_handover(
    context: &NasContext,
    chain: &AsKeyChain,
    container: Option<&IntraN1Container>,
    ncc: u8,
    key_set_change_indicator: bool,
    last_smc_ul_count: u32,
    target: RanTarget,
    pci: u16,
    freq_dl: u32,
) -> Result<UeHandover, Error> {
    let mut new_ctx = context.clone();
    let mut kamf_changed = false;
    if let Some(c) = container {
        if c.ngksi.value != context.ngksi.value {
            return Err(Error::Procedure(
                "the container's ngKSI does not identify the current KAMF",
            ));
        }
        let estimated = estimate_dl_count(context.dl_count, c.sn)?;
        let (candidate_kamf, new_counts) = if c.key_amf_change {
            (
                kamf_prime(&context.kamf, MobilityKind::Handover, estimated),
                true,
            )
        } else {
            (context.kamf.clone(), false)
        };
        let keys = candidate_kamf.nas_keys(c.enc, c.int);
        c.verify(&keys.int)?;
        new_ctx.kamf = candidate_kamf;
        new_ctx.enc = c.enc;
        new_ctx.int = c.int;
        new_ctx.ngksi = c.ngksi;
        if new_counts {
            new_ctx.ul_count = 0;
            new_ctx.dl_count = 0;
            kamf_changed = true;
        } else {
            new_ctx.dl_count = estimated;
        }
    }
    let mut new_chain = if key_set_change_indicator {
        let temporary = if kamf_changed {
            kgnb(&new_ctx.kamf, MAPPED_KEY_UL_COUNT)
        } else {
            kgnb(&new_ctx.kamf, last_smc_ul_count)
        };
        AsKeyChain::from_kgnb(new_ctx.kamf.clone(), temporary)
    } else if kamf_changed {
        return Err(Error::Procedure(
            "a new KAMF needs keySetChangeIndicator in the handover command",
        ));
    } else {
        chain.clone()
    };
    new_chain.handover(target, pci, freq_dl, ncc)?;
    Ok(UeHandover {
        context: new_ctx,
        chain: new_chain,
    })
}

/// The AMF's `NH` for the next handover after the stored `{NH, NCC}`: A.10 with the stored NH as the synchronisation input.
pub fn next_stored_nh(kamf: &Kamf, stored: &Nh, stored_ncc: u8) -> (Nh, u8) {
    (nh_next(kamf, stored), (stored_ncc + 1) % 8)
}

/// The parameters the source AMF returns to the target AMF at a mobility registration update (6.9.3).
#[derive(Debug, Clone)]
pub struct RegistrationTransfer {
    /// The new KAMF' when the source AMF derived one, otherwise the current KAMF.
    pub kamf: Kamf,
    /// The ngKSI (value and type of the current KAMF's).
    pub ngksi: NgKsi,
    /// `keyAmfHDerivationInd`.
    pub key_amf_h_derivation_ind: bool,
}

/// 6.9.3, source AMF: by local policy `horizontal`, derive KAMF' from the current KAMF and the uplink NAS COUNT of the received
/// Registration Request (A.13, DIRECTION 0); the old KAMF is then not transferred.
pub fn source_amf_registration(
    context: &NasContext,
    ul_count_of_registration_request: u32,
    horizontal: bool,
) -> RegistrationTransfer {
    if horizontal {
        RegistrationTransfer {
            kamf: kamf_prime(
                &context.kamf,
                MobilityKind::Idle,
                ul_count_of_registration_request,
            ),
            ngksi: context.ngksi,
            key_amf_h_derivation_ind: true,
        }
    } else {
        RegistrationTransfer {
            kamf: context.kamf.clone(),
            ngksi: context.ngksi,
            key_amf_h_derivation_ind: false,
        }
    }
}

/// 6.9.3, target AMF: takes the transferred KAMF into use after `keyAmfHDerivationInd`: NAS COUNTs 0 and NAS keys for the selected
/// algorithms. The NAS Security Mode Command it sends then has K_AMF_change_flag = 1 and the ngKSI.
pub fn target_amf_registration(
    t: &RegistrationTransfer,
    enc: CipherAlg,
    int: IntegrityAlg,
    ul_count: u32,
    dl_count: u32,
) -> NasContext {
    let reset = t.key_amf_h_derivation_ind;
    NasContext {
        kamf: t.kamf.clone(),
        ngksi: t.ngksi,
        ul_count: if reset { 0 } else { ul_count },
        dl_count: if reset { 0 } else { dl_count },
        enc,
        int,
    }
}
