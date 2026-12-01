//! The home-network side of AKA: authentication vector generation and re-synchronisation (TS 33.102 §6.3.2, §6.3.5).
//!
//! The AuC itself holds no state here: choosing SQN and RAND, storing SQNHE and deciding what to do after a synchronisation
//! failure is the caller's job (see [`crate::sqn`] for helpers).

use sec_core::{Autn, Key128, Rand};
use subtle::ConstantTimeEq;

use crate::{
    AkaAlgorithm, Amf, Res, Sqn,
    autn::{Auts, build_autn, xor6},
};

/// An authentication vector in "quintet" form: `RAND`, `XRES`, `CK`, `IK`, `AUTN`.
///
/// For EPS and 5G, CK and IK stay inside the home network: `sec-eps` derives KASME and `sec-5gs` derives KAUSF from them.
pub struct Quintet {
    /// The random challenge.
    pub rand: Rand,
    /// The expected response.
    pub xres: Res,
    /// The cipher key.
    pub ck: Key128,
    /// The integrity key.
    pub ik: Key128,
    /// The authentication token `(SQN ⊕ AK) ‖ AMF ‖ MAC-A`.
    pub autn: Autn,
}

impl core::fmt::Debug for Quintet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "Quintet(rand: {:?}, autn: {:?}, ****)",
            self.rand, self.autn
        )
    }
}

/// Why an AUTS was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ResyncError {
    /// MAC-S does not verify: the AUTS was not produced by the USIM holding this key for this RAND.
    #[error("AUTS rejected: MAC-S does not verify")]
    MacFailure,
}

/// The HE/AuC for one subscriber's algorithm instance.
#[derive(Debug)]
pub struct Auc<A: AkaAlgorithm> {
    algo: A,
}

impl<A: AkaAlgorithm> Auc<A> {
    /// Wraps an algorithm instance (K and OPc / TOPc already bound).
    pub fn new(algo: A) -> Self {
        Self { algo }
    }

    /// The algorithm instance.
    pub fn algorithm(&self) -> &A {
        &self.algo
    }

    /// Generates one authentication vector for the given RAND, SQN and AMF (TS 33.102 §6.3.2).
    pub fn generate(&self, rand: &Rand, sqn: &Sqn, amf: &Amf) -> Quintet {
        let mac = self.algo.f1(rand, sqn, amf);
        let o = self.algo.f2345(rand);
        Quintet {
            rand: *rand,
            xres: o.res,
            ck: o.ck,
            ik: o.ik,
            autn: build_autn(sqn, &o.ak, amf, &mac),
        }
    }

    /// Verifies an AUTS received with a synchronisation failure and returns SQNMS (TS 33.102 §6.3.5 steps 1 and 4).
    ///
    /// `SQNMS = Conc(SQNMS) ⊕ f5*(RAND)`, then MAC-S must equal `f1*(SQNMS, RAND, AMF = 0x0000)`. Whether to reset SQNHE to
    /// SQNMS (step 5) is the caller's decision.
    pub fn resync(&self, rand: &Rand, auts: &Auts) -> Result<Sqn, ResyncError> {
        let sqn_ms = xor6(&auts.conc_sqn_ms(), &self.algo.f5_star(rand));
        let expected = self.algo.f1_star(rand, &sqn_ms, &[0, 0]);
        if bool::from(expected.ct_eq(&auts.mac_s())) {
            Ok(sqn_ms)
        } else {
            Err(ResyncError::MacFailure)
        }
    }
}
