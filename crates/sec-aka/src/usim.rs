//! The USIM side of AKA: verification of RAND/AUTN, the response and the re-synchronisation token (TS 33.102 §6.3.3).
//!
//! Order of checks (TS 33.401 §6.1.2 / TS 33.402: the UE first checks the separation bit; TS 33.102 §6.3.3: MAC, then SQN):
//!
//! 1. AMF separation bit, when the access requires it (EPS and 5G do: [`AmfPolicy::RequireSeparationBit`]);
//! 2. `AK = f5(RAND)`, `SQN = (SQN ⊕ AK) ⊕ AK`, `XMAC = f1(SQN, RAND, AMF)`; XMAC ≠ MAC → [`AuthFailure::MacFailure`];
//! 3. freshness of SQN by the [`SqnPolicy`]; stale → [`AuthFailure::SyncFailure`] carrying AUTS
//!    `= (SQNMS ⊕ f5*(RAND)) ‖ f1*(SQNMS, RAND, AMF = 0x0000)`;
//! 4. otherwise RES, CK and IK (`f2`, `f3`, `f4`).
//!
//! The SQN state only changes when all checks pass.

use sec_core::{Autn, Key128, Rand};
use subtle::ConstantTimeEq;

use crate::{
    AkaAlgorithm, Res, Sqn,
    autn::{Auts, parse_autn, separation_bit, xor6},
    sqn::{SqnCheck, SqnPolicy, sqn_to_u64, u64_to_sqn},
};

/// Whether the AMF separation bit must be 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmfPolicy {
    /// Do not look at the bit (UMTS; the bit may then carry an operator-specific meaning, TS 33.102 Annex F).
    Ignore,
    /// Reject AUTN with the bit cleared: required for E-UTRAN (TS 33.401), EAP-AKA' (TS 33.402) and 5G (TS 33.501).
    RequireSeparationBit,
}

/// A successful authentication: the values the USIM hands to the ME.
pub struct UsimSuccess {
    /// RES, sent to the network.
    pub res: Res,
    /// The cipher key CK.
    pub ck: Key128,
    /// The integrity key IK.
    pub ik: Key128,
    /// The accepted sequence number.
    pub sqn: Sqn,
    /// SQN ⊕ AK as received in AUTN (an input of the KASME / KAUSF derivations).
    pub sqn_xor_ak: [u8; 6],
}

impl core::fmt::Debug for UsimSuccess {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("UsimSuccess(****)")
    }
}

/// Why the USIM rejected an authentication request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AuthFailure {
    /// The AMF separation bit is 0 although the access requires 1.
    #[error("AMF separation bit is not set")]
    SeparationBitNotSet,
    /// XMAC ≠ MAC: AUTN was not produced with this key (cause "MAC failure").
    #[error("MAC failure")]
    MacFailure,
    /// SQN not fresh (cause "synch failure"); the AUTS goes back to the network.
    #[error("synchronisation failure")]
    SyncFailure(Auts),
}

/// A USIM: the algorithm instance and the sequence-number state.
#[derive(Debug)]
pub struct Usim<A: AkaAlgorithm, P: SqnPolicy> {
    algo: A,
    sqn: P,
    amf_policy: AmfPolicy,
}

impl<A: AkaAlgorithm, P: SqnPolicy> Usim<A, P> {
    /// Creates a USIM. Use [`AmfPolicy::RequireSeparationBit`] for 4G and 5G.
    pub fn new(algo: A, sqn: P, amf_policy: AmfPolicy) -> Self {
        Self {
            algo,
            sqn,
            amf_policy,
        }
    }

    /// The sequence-number state (to persist it).
    pub fn sqn_policy(&self) -> &P {
        &self.sqn
    }

    /// Verifies RAND/AUTN and answers.
    pub fn authenticate(&mut self, rand: &Rand, autn: &Autn) -> Result<UsimSuccess, AuthFailure> {
        let parts = parse_autn(autn);
        if self.amf_policy == AmfPolicy::RequireSeparationBit && !separation_bit(&parts.amf) {
            return Err(AuthFailure::SeparationBitNotSet);
        }
        let out = self.algo.f2345(rand);
        let sqn: Sqn = xor6(&parts.sqn_xor_ak, &out.ak);
        let xmac = self.algo.f1(rand, &sqn, &parts.amf);
        if !bool::from(xmac.ct_eq(&parts.mac)) {
            return Err(AuthFailure::MacFailure);
        }
        if self.sqn.check_and_accept(sqn_to_u64(&sqn)) == SqnCheck::Stale {
            return Err(AuthFailure::SyncFailure(self.auts(rand)));
        }
        Ok(UsimSuccess {
            res: out.res,
            ck: out.ck,
            ik: out.ik,
            sqn,
            sqn_xor_ak: parts.sqn_xor_ak,
        })
    }

    /// `AUTS = Conc(SQNMS) ‖ MAC-S` for the current SQNMS and the RAND of the failed request.
    pub fn auts(&self, rand: &Rand) -> Auts {
        let sqn_ms = u64_to_sqn(self.sqn.sqn_ms()).expect("SQNMS is a 48-bit value");
        let conc = xor6(&sqn_ms, &self.algo.f5_star(rand));
        Auts::new(&conc, &self.algo.f1_star(rand, &sqn_ms, &[0, 0]))
    }
}
