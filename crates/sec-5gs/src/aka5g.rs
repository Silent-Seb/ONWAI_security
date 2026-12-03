//! 5G AKA (TS 33.501 clause 6.1.3.2): the ARPF, AUSF, SEAF and UE roles on top of `sec-aka`.
//!
//! The numbers are the steps of Figure 6.1.3.2-1.
//!
//! | Step | Role | What happens | Here |
//! |---|---|---|---|
//! | 1 | UDM/ARPF | AV with the AMF separation bit set to 1, then KAUSF (A.2) and XRES* (A.4) | [`Arpf::generate_he_av`] |
//! | 4-5 | AUSF | HXRES* (A.5) and KSEAF (A.6); only `(RAND, AUTN, HXRES*)` goes to the SEAF | [`Ausf::derive_se_av`] |
//! | 7 | UE | the USIM checks AUTN, the ME needs the separation bit, then RES* (A.4), KAUSF (A.2), KSEAF (A.6) | [`Ue::respond`] |
//! | 9 | SEAF | HRES* from RES* (A.5) against HXRES* | [`Seaf::check_hres_star`] |
//! | 11-12 | AUSF | RES* against the stored XRES*; on success KSEAF goes to the SEAF | [`PendingConfirmation::confirm`] |
//! | 12 | SEAF | KAMF from KSEAF, SUPI and ABBA (A.7) | [`Seaf::derive_kamf`] / [`UeResponse::kamf`] |
//!
//! **Failure branches.** A USIM that rejects AUTN reports MAC failure, a missing separation bit, or a synchronisation failure with
//! an AUTS ([`AuthFailure`]); the SEAF forwards RAND and AUTS and the ARPF calls [`Arpf::resync`] and issues a new vector
//! (6.1.3.3). If HRES* ≠ HXRES* in the SEAF, or RES* ≠ XRES* in the AUSF, the authentication fails ([`decide`], 6.1.3.2.2). The SEAF
//! still sends RES* to the AUSF in the first case (step 10) so that the home network learns the result.
//!
//! Choosing RAND and SQN, storing the pending state between the messages, expiry of the 5G AV (step 11: "may verify") and the
//! linking to the UDM registration (6.1.4) belong to the caller.

use sec_aka::{
    AkaAlgorithm, Amf, Sqn,
    auc::{Auc, ResyncError},
    autn::{Auts, parse_autn, with_separation_bit},
    sqn::SqnPolicy,
    usim::{AmfPolicy, AuthFailure, Usim},
};
use sec_core::{Autn, Rand};
use subtle::ConstantTimeEq;

use crate::{
    SnName,
    annex_a::{self as a, Abba},
    keys::{Ck, HresStar, Ik, Kamf, Kausf, Kseaf, ResStar},
    supi::Supi,
};

/// The 5G HE AV: what the UDM/ARPF returns to the AUSF (step 2). The KAUSF never leaves the home network.
pub struct HeAv {
    /// RAND.
    pub rand: Rand,
    /// AUTN, with the AMF separation bit set.
    pub autn: Autn,
    /// XRES*.
    pub xres_star: ResStar,
    /// KAUSF.
    pub kausf: Kausf,
}

impl core::fmt::Debug for HeAv {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "HeAv(rand: {:?}, autn: {:?}, ****)",
            self.rand, self.autn
        )
    }
}

/// The 5G SE AV: what the AUSF returns to the SEAF (step 5), with HXRES* in place of XRES* and no key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeAv {
    /// RAND.
    pub rand: Rand,
    /// AUTN.
    pub autn: Autn,
    /// HXRES*.
    pub hxres_star: HresStar,
}

/// The UDM/ARPF.
#[derive(Debug)]
pub struct Arpf<A: AkaAlgorithm> {
    auc: Auc<A>,
}

impl<A: AkaAlgorithm> Arpf<A> {
    /// Wraps the subscriber's algorithm instance (K and OPc / TOPc bound).
    pub fn new(algo: A) -> Self {
        Self {
            auc: Auc::new(algo),
        }
    }

    /// The AuC (for the sequence-number side).
    pub fn auc(&self) -> &Auc<A> {
        &self.auc
    }

    /// Step 1: creates a 5G HE AV for the serving network `snn`. The AMF separation bit is set to 1 whatever `amf` says.
    pub fn generate_he_av(&self, snn: &SnName, rand: &Rand, sqn: &Sqn, amf: &Amf) -> HeAv {
        let amf = with_separation_bit(amf, true);
        let q = self.auc.generate(rand, sqn, &amf);
        let sx = parse_autn(&q.autn).sqn_xor_ak;
        let (ck, ik) = (Ck::new(*q.ck.expose()), Ik::new(*q.ik.expose()));
        let xres_star = a::res_star(&ck, &ik, snn, rand.as_bytes(), q.xres.as_bytes())
            .expect("XRES is 4 to 16 octets by construction");
        HeAv {
            rand: q.rand,
            autn: q.autn,
            xres_star,
            kausf: a::kausf(&ck, &ik, snn, &sx),
        }
    }

    /// Synchronisation failure recovery (6.1.3.3.2, TS 33.102 6.3.5): verifies the AUTS for the RAND of the failed request and
    /// returns SQNMS. The caller then resets SQNHE and calls [`generate_he_av`](Self::generate_he_av) again.
    pub fn resync(&self, rand: &Rand, auts: &Auts) -> Result<Sqn, ResyncError> {
        self.auc.resync(rand, auts)
    }
}

/// The AUSF. Stateless: the pending state is the value returned by [`derive_se_av`](Self::derive_se_av).
#[derive(Debug, Clone, Copy)]
pub struct Ausf;

/// What the AUSF keeps after step 3 until the authentication confirmation arrives (step 11).
pub struct PendingConfirmation {
    xres_star: ResStar,
    kausf: Kausf,
    snn: SnName,
}

impl core::fmt::Debug for PendingConfirmation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PendingConfirmation({}, ****)", self.snn)
    }
}

/// RES* did not equal the stored XRES*.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("RES* does not match XRES*")]
pub struct ResStarMismatch;

/// The keys the AUSF holds after a successful confirmation.
pub struct Confirmed {
    /// KAUSF, stored by the AUSF according to the home operator's policy.
    pub kausf: Kausf,
    /// KSEAF, sent to the SEAF with the authentication result.
    pub kseaf: Kseaf,
}

impl core::fmt::Debug for Confirmed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Confirmed(****)")
    }
}

impl Ausf {
    /// Steps 3-5: derives HXRES* from XRES* (A.5) and returns the SE AV for the SEAF together with the state to keep.
    pub fn derive_se_av(he: HeAv, snn: &SnName) -> (SeAv, PendingConfirmation) {
        let se = SeAv {
            hxres_star: a::hres_star(he.rand.as_bytes(), &he.xres_star),
            rand: he.rand,
            autn: he.autn,
        };
        let pending = PendingConfirmation {
            xres_star: he.xres_star,
            kausf: he.kausf,
            snn: snn.clone(),
        };
        (se, pending)
    }
}

impl PendingConfirmation {
    /// Steps 11-12: compares the RES* from the SEAF with the stored XRES* in constant time; on success derives KSEAF (A.6).
    pub fn confirm(self, res_star: &ResStar) -> Result<Confirmed, ResStarMismatch> {
        if !bool::from(self.xres_star.as_bytes().ct_eq(res_star.as_bytes())) {
            return Err(ResStarMismatch);
        }
        let kseaf = a::kseaf(&self.kausf, &self.snn);
        Ok(Confirmed {
            kausf: self.kausf,
            kseaf,
        })
    }
}

/// The SEAF.
#[derive(Debug, Clone, Copy)]
pub struct Seaf;

impl Seaf {
    /// Step 9: HRES* from the UE's RES* (A.5) against the HXRES* of the SE AV, in constant time. `false` means the authentication
    /// is unsuccessful from the serving network's point of view (the SEAF still sends RES* to the AUSF).
    #[must_use = "a false result means the response must be rejected; ignoring it skips the check"]
    pub fn check_hres_star(rand: &Rand, res_star: &ResStar, hxres_star: &HresStar) -> bool {
        let hres = a::hres_star(rand.as_bytes(), res_star);
        hres.as_bytes().ct_eq(hxres_star.as_bytes()).into()
    }

    /// Step 12: KAMF from KSEAF, the SUPI and the ABBA parameter (A.7). KSEAF is deleted afterwards (6.2.2.1): it is taken by value.
    pub fn derive_kamf(kseaf: Kseaf, supi: &Supi, abba: &Abba) -> Kamf {
        a::kamf(&kseaf, supi, abba)
    }
}

/// Why the authentication was rejected (6.1.3.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Rejection {
    /// HRES* ≠ HXRES* in the SEAF only.
    #[error("HRES* does not match HXRES* in the SEAF")]
    SeafMismatch,
    /// RES* ≠ XRES* in the AUSF only.
    #[error("RES* does not match XRES* in the AUSF")]
    AusfMismatch,
    /// Both checks failed.
    #[error("RES* verification failed in the SEAF and in the AUSF")]
    Both,
}

/// The SEAF's final decision after step 12: success only if both its own check and the AUSF's answer succeeded. On a rejection the
/// SEAF sends an Authentication Reject (SUCI used) or starts an identification procedure (5G-GUTI used).
pub fn decide(
    seaf_ok: bool,
    ausf: Result<Confirmed, ResStarMismatch>,
) -> Result<Confirmed, Rejection> {
    match (seaf_ok, ausf) {
        (true, Ok(c)) => Ok(c),
        (false, Ok(_)) => Err(Rejection::SeafMismatch),
        (true, Err(_)) => Err(Rejection::AusfMismatch),
        (false, Err(_)) => Err(Rejection::Both),
    }
}

/// What the ME returns to the SEAF and keeps after step 7.
pub struct UeResponse {
    /// RES* for the SEAF (step 8).
    pub res_star: ResStar,
    /// KAUSF.
    pub kausf: Kausf,
    /// KSEAF.
    pub kseaf: Kseaf,
}

impl core::fmt::Debug for UeResponse {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "UeResponse(res_star: {:?}, ****)", self.res_star)
    }
}

impl UeResponse {
    /// KAMF from KSEAF, the SUPI and the ABBA parameter the SEAF sent (A.7).
    pub fn kamf(&self, supi: &Supi, abba: &Abba) -> Kamf {
        a::kamf(&self.kseaf, supi, abba)
    }
}

/// The UE: a USIM that requires the separation bit and the ME's derivations.
#[derive(Debug)]
pub struct Ue<A: AkaAlgorithm, P: SqnPolicy> {
    usim: Usim<A, P>,
}

impl<A: AkaAlgorithm, P: SqnPolicy> Ue<A, P> {
    /// A UE with the given algorithm instance and SQN state (separation bit required, step 7).
    pub fn new(algo: A, sqn: P) -> Self {
        Self {
            usim: Usim::new(algo, sqn, AmfPolicy::RequireSeparationBit),
        }
    }

    /// The USIM (to persist the SQN state).
    pub fn usim(&self) -> &Usim<A, P> {
        &self.usim
    }

    /// Step 7: verifies RAND and AUTN and derives RES*, KAUSF and KSEAF for the serving network `snn` that the UE builds itself
    /// (6.1.1.4.2). A synchronisation failure carries the AUTS for the Authentication Failure message.
    pub fn respond(
        &mut self,
        snn: &SnName,
        rand: &Rand,
        autn: &Autn,
    ) -> Result<UeResponse, AuthFailure> {
        let s = self.usim.authenticate(rand, autn)?;
        let (ck, ik) = (Ck::new(*s.ck.expose()), Ik::new(*s.ik.expose()));
        let kausf = a::kausf(&ck, &ik, snn, &s.sqn_xor_ak);
        Ok(UeResponse {
            res_star: a::res_star(&ck, &ik, snn, rand.as_bytes(), s.res.as_bytes())
                .expect("RES is 4 to 16 octets by construction"),
            kseaf: a::kseaf(&kausf, snn),
            kausf,
        })
    }
}
