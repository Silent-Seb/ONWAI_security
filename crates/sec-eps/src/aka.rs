//! EPS AKA (TS 33.401 clause 6.1): the HSS, MME and UE roles on top of `sec-aka`.
//!
//! * The **HSS** turns the AKA quintet into an EPS authentication vector `(RAND, AUTN, XRES, KASME)`; CK and IK never leave it
//!   (6.1.2). The AMF *separation bit* of AUTN is forced to 1 ("if the Network Type equals E-UTRAN").
//! * The **MME** compares RES with XRES ([`check_res`]) and keeps KASME.
//! * The **UE** (USIM + ME) requires the separation bit (6.1.1), checks MAC and SQN as in TS 33.102, and derives KASME with the
//!   SN id of the network it is attached to (A.2).

use sec_aka::{
    AkaAlgorithm, Amf, Res, Sqn,
    auc::Auc,
    autn::{parse_autn, with_separation_bit},
    sqn::SqnPolicy,
    usim::{AmfPolicy, AuthFailure, Usim},
};
use sec_core::{Autn, Plmn, Rand};

use crate::{
    annex_a::kasme as derive_kasme,
    keys::{Ck, Ik, Kasme},
};

/// An EPS authentication vector as the HSS sends it to the MME (TS 33.401 6.1.2).
pub struct EpsAv {
    /// RAND.
    pub rand: Rand,
    /// AUTN, with the AMF separation bit set.
    pub autn: Autn,
    /// XRES.
    pub xres: Res,
    /// KASME, bound to the serving network.
    pub kasme: Kasme,
}

impl core::fmt::Debug for EpsAv {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "EpsAv(rand: {:?}, autn: {:?}, ****)",
            self.rand, self.autn
        )
    }
}

/// The HSS side: wraps the subscriber's AKA algorithm instance (Milenage or TUAK).
#[derive(Debug)]
pub struct Hss<A: AkaAlgorithm> {
    auc: Auc<A>,
}

impl<A: AkaAlgorithm> Hss<A> {
    /// Wraps an algorithm instance with K and OPc already bound.
    pub fn new(algo: A) -> Self {
        Self {
            auc: Auc::new(algo),
        }
    }

    /// The underlying AuC (for re-synchronisation: [`Auc::resync`]).
    pub fn auc(&self) -> &Auc<A> {
        &self.auc
    }

    /// Generates one EPS authentication vector for the serving network `plmn`.
    ///
    /// `amf` is the operator's AMF value; bit 0 (the separation bit) is set to 1 as 6.1.2 requires for E-UTRAN. Choosing RAND and
    /// SQN is the caller's job.
    pub fn generate(&self, plmn: &Plmn, rand: &Rand, sqn: &Sqn, amf: &Amf) -> EpsAv {
        let amf = with_separation_bit(amf, true);
        let q = self.auc.generate(rand, sqn, &amf);
        let sqn_xor_ak = parse_autn(&q.autn).sqn_xor_ak;
        let kasme = derive_kasme(
            &Ck::new(*q.ck.expose()),
            &Ik::new(*q.ik.expose()),
            plmn,
            &sqn_xor_ak,
        );
        EpsAv {
            rand: q.rand,
            autn: q.autn,
            xres: q.xres,
            kasme,
        }
    }
}

/// The MME's check of the UE's answer: RES must equal XRES (6.1.1). Constant time.
#[must_use = "a false result means authentication failed; ignoring it skips the check"]
pub fn check_res(xres: &Res, res: &Res) -> bool {
    xres.ct_eq(res)
}

/// What the UE returns after a successful EPS AKA run.
pub struct UeAuthSuccess {
    /// RES for the MME.
    pub res: Res,
    /// KASME computed from CK, IK, the SN id and SQN ⊕ AK.
    pub kasme: Kasme,
}

impl core::fmt::Debug for UeAuthSuccess {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UeAuthSuccess(****)")
    }
}

/// The UE side: a USIM that requires the separation bit, plus the ME's KASME derivation.
#[derive(Debug)]
pub struct Ue<A: AkaAlgorithm, P: SqnPolicy> {
    usim: Usim<A, P>,
}

impl<A: AkaAlgorithm, P: SqnPolicy> Ue<A, P> {
    /// A UE with the given algorithm instance and SQN state; the AMF policy is fixed to "separation bit required" (6.1.1).
    pub fn new(algo: A, sqn: P) -> Self {
        Self {
            usim: Usim::new(algo, sqn, AmfPolicy::RequireSeparationBit),
        }
    }

    /// The USIM (to persist the SQN state or build an AUTS).
    pub fn usim(&self) -> &Usim<A, P> {
        &self.usim
    }

    /// Handles RAND and AUTN of an authentication request received in the network `plmn`.
    ///
    /// On a synchronisation failure the error carries the AUTS to send back.
    pub fn authenticate(
        &mut self,
        plmn: &Plmn,
        rand: &Rand,
        autn: &Autn,
    ) -> Result<UeAuthSuccess, AuthFailure> {
        let s = self.usim.authenticate(rand, autn)?;
        let kasme = derive_kasme(
            &Ck::new(*s.ck.expose()),
            &Ik::new(*s.ik.expose()),
            plmn,
            &s.sqn_xor_ak,
        );
        Ok(UeAuthSuccess { res: s.res, kasme })
    }
}
