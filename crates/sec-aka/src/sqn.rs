//! Sequence numbers: generation in the AuC and freshness checking in the USIM (TS 33.102 Annex C, informative).
//!
//! `SQN = SEQ ‖ IND` where IND (the least significant `ind_bits` bits, 5 in all example profiles) selects an entry of an array
//! of `a = 2^ind_bits` previously accepted SEQ values (the "array scheme"), so that vectors may be used slightly out of order.
//!
//! * AuC, non-time-based (C.1.1.2): [`SqnGenerator`] increments SEQ and cycles IND.
//! * AuC, general partly time-based scheme (C.1.1.1): [`next_seq_general`]. The inequality signs of rules (5)(ii) are missing
//!   in the text extracted from the local copy of the specification and were reconstructed as `<=`; **verify** against the original.
//! * USIM (C.2): [`ArraySqnPolicy`] with protection against wrap-around (`SEQ - SEQMS <= Δ`, C.2.1), the optional age limit `L`,
//!   and the array rule `SEQ > SEQMS(IND)` (C.2.2).
//!
//! How sequence numbers are managed is an operator decision (TS 33.102 C.4); the [`SqnPolicy`] trait lets a USIM simulator or a
//! test tool plug in another scheme.

use sec_core::Error;

use crate::Sqn;

/// Largest 48-bit sequence number.
pub const SQN_MAX: u64 = (1 << 48) - 1;

/// SQN as a number (big endian, 48 bits).
pub fn sqn_to_u64(sqn: &Sqn) -> u64 {
    sqn.iter().fold(0u64, |a, b| (a << 8) | u64::from(*b))
}

/// A number as a 6-octet SQN; `None` if it does not fit in 48 bits.
pub fn u64_to_sqn(v: u64) -> Option<Sqn> {
    (v <= SQN_MAX).then(|| v.to_be_bytes()[2..].try_into().expect("6 octets"))
}

/// The split of SQN into SEQ and IND.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SqnLayout {
    /// Length of IND in bits (1..=16); 5 in the example profiles of TS 33.102 C.3.
    pub ind_bits: u32,
}

impl SqnLayout {
    /// The 5-bit index of the example profiles (array size 32).
    pub const PROFILE: SqnLayout = SqnLayout { ind_bits: 5 };

    fn check(&self) -> Result<(), Error> {
        if (1..=16).contains(&self.ind_bits) {
            Ok(())
        } else {
            Err(Error::InvalidParameter("IND length must be 1..=16 bits"))
        }
    }

    /// Array size `a = 2^ind_bits`.
    pub fn array_size(&self) -> usize {
        1 << self.ind_bits
    }

    /// SEQ of a sequence number.
    pub fn seq(&self, sqn: u64) -> u64 {
        sqn >> self.ind_bits
    }

    /// IND of a sequence number.
    pub fn ind(&self, sqn: u64) -> usize {
        (sqn & ((1 << self.ind_bits) - 1)) as usize
    }

    /// `SEQ ‖ IND`.
    pub fn join(&self, seq: u64, ind: usize) -> u64 {
        (seq << self.ind_bits) | ind as u64
    }
}

/// Home-network sequence number counter without a clock (TS 33.102 C.1.1.2) and the index allocation rule of C.3.4.
#[derive(Debug, Clone)]
pub struct SqnGenerator {
    layout: SqnLayout,
    seq: u64,
    ind: usize,
}

impl SqnGenerator {
    /// Starts from `SQNHE = 0`.
    pub fn new(layout: SqnLayout) -> Result<Self, Error> {
        layout.check()?;
        Ok(Self {
            layout,
            seq: 0,
            ind: 0,
        })
    }

    /// Restores the counter from a stored SQNHE.
    pub fn from_sqn(layout: SqnLayout, sqn: u64) -> Result<Self, Error> {
        layout.check()?;
        if sqn > SQN_MAX {
            return Err(Error::InvalidParameter("SQN does not fit in 48 bits"));
        }
        Ok(Self {
            layout,
            seq: layout.seq(sqn),
            ind: layout.ind(sqn),
        })
    }

    /// The current SQNHE.
    pub fn current(&self) -> u64 {
        self.layout.join(self.seq, self.ind)
    }

    /// The SQN for the next authentication vector: SEQ + 1 and the next index (cyclic, C.3.4).
    pub fn next_sqn(&mut self) -> Result<Sqn, Error> {
        self.step((self.ind + 1) % self.layout.array_size())
    }

    /// The SQN for the next vector of the *same batch*: SEQ + 1 and the same index (C.3.4).
    pub fn next_sqn_in_batch(&mut self) -> Result<Sqn, Error> {
        self.step(self.ind)
    }

    /// Resets the counter after a successful re-synchronisation: SQNHE becomes SQNMS (TS 33.102 §6.3.5 step 5).
    pub fn reset_to(&mut self, sqn_ms: u64) -> Result<(), Error> {
        *self = Self::from_sqn(self.layout, sqn_ms)?;
        Ok(())
    }

    fn step(&mut self, ind: usize) -> Result<Sqn, Error> {
        let seq = self.seq + 1;
        let sqn = self.layout.join(seq, ind);
        let out = u64_to_sqn(sqn).ok_or(Error::InvalidParameter("SQN space exhausted"))?;
        self.seq = seq;
        self.ind = ind;
        Ok(out)
    }
}

/// The general scheme of TS 33.102 C.1.1.1 rule (5): the next SEQ from the stored `SEQHE = SEQ1HE ‖ SEQ2HE`, the global counter
/// `GLC` (a clock modulo `p = 2^n`) and the parameter `D`. `seq2_bits` is `n`, the length of SEQ2 and of GLC.
///
/// * (i)   `SEQ2HE < GLC < SEQ2HE + p - D + 1`  → `SEQ1HE ‖ GLC`
/// * (ii)  `GLC <= SEQ2HE <= GLC + D - 1` or `SEQ2HE + p - D + 1 <= GLC` → `SEQHE + 1`
/// * (iii) `GLC + D - 1 < SEQ2HE`  → `(SEQ1HE + 1) ‖ GLC`
// The inequalities are written as in the specification (rule (5)); clippy would rewrite them into less recognisable forms.
#[allow(clippy::int_plus_one)]
pub fn next_seq_general(seq_he: u64, glc: u64, seq2_bits: u32, d: u64) -> Result<u64, Error> {
    if !(1..=47).contains(&seq2_bits) || d == 0 || d >= (1 << seq2_bits) {
        return Err(Error::InvalidParameter(
            "need 1 <= n <= 47 and 0 < D << 2^n",
        ));
    }
    let p = 1u64 << seq2_bits;
    if glc >= p {
        return Err(Error::InvalidParameter("GLC must be smaller than 2^n"));
    }
    let seq1 = seq_he >> seq2_bits;
    let seq2 = seq_he & (p - 1);
    Ok(if seq2 < glc && glc < seq2 + p - d + 1 {
        (seq1 << seq2_bits) | glc
    } else if (glc <= seq2 && seq2 <= glc + d - 1) || seq2 + p - d + 1 <= glc {
        seq_he + 1
    } else {
        ((seq1 + 1) << seq2_bits) | glc
    })
}

/// The USIM's verdict on a received sequence number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqnCheck {
    /// Fresh: accepted and recorded.
    Fresh,
    /// Not acceptable: the USIM answers with a synchronisation failure carrying SQNMS.
    Stale,
}

/// How a USIM decides whether a received SQN is fresh (TS 33.102 Annex C.2 is one such scheme).
pub trait SqnPolicy {
    /// Checks `sqn`; when it is [`SqnCheck::Fresh`] the policy records it. A stale sequence number must not change the state.
    fn check_and_accept(&mut self, sqn: u64) -> SqnCheck;
    /// SQNMS: the highest sequence number accepted so far (sent concealed in AUTS).
    fn sqn_ms(&self) -> u64;
}

/// The array scheme of TS 33.102 C.2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArraySqnPolicy {
    layout: SqnLayout,
    delta: u64,
    age_limit: Option<u64>,
    array: Vec<u64>,
    highest: u64,
}

impl ArraySqnPolicy {
    /// Parameters of the example profiles: 5-bit IND (array of 32), `Δ = 2^28`, no age limit; all entries zero.
    pub fn profile() -> Self {
        Self::new(SqnLayout::PROFILE, 1 << 28, None).expect("profile parameters are valid")
    }

    /// A policy with the given IND length, the wrap-around protection `delta` (Δ, C.2.1) and the optional age limit `L` (C.2.2).
    pub fn new(layout: SqnLayout, delta: u64, age_limit: Option<u64>) -> Result<Self, Error> {
        layout.check()?;
        Ok(Self {
            layout,
            delta,
            age_limit,
            array: vec![0; layout.array_size()],
            highest: 0,
        })
    }

    /// The stored `SEQMS(0..a-1)` and SQNMS, for persisting the USIM state.
    pub fn state(&self) -> (&[u64], u64) {
        (&self.array, self.highest)
    }

    /// Restores a stored state.
    pub fn restore(&mut self, array: &[u64], sqn_ms: u64) -> Result<(), Error> {
        if array.len() != self.layout.array_size() || sqn_ms > SQN_MAX {
            return Err(Error::InvalidParameter(
                "state does not match the array size / 48-bit SQN",
            ));
        }
        self.array.copy_from_slice(array);
        self.highest = sqn_ms;
        Ok(())
    }
}

impl SqnPolicy for ArraySqnPolicy {
    fn check_and_accept(&mut self, sqn: u64) -> SqnCheck {
        let seq = self.layout.seq(sqn);
        let ind = self.layout.ind(sqn);
        let seq_ms = self.layout.seq(self.highest);
        // C.2.1: only increases of at most Δ over SEQMS are accepted.
        if seq > seq_ms && seq - seq_ms > self.delta {
            return SqnCheck::Stale;
        }
        // C.2.2: optional age limit, SEQMS - SEQ < L.
        if let Some(limit) = self.age_limit
            && seq_ms > seq
            && seq_ms - seq >= limit
        {
            return SqnCheck::Stale;
        }
        // C.2.2 (a)/(b): compare with the array entry selected by IND.
        if seq > self.array[ind] {
            self.array[ind] = seq;
            self.highest = self.highest.max(sqn);
            SqnCheck::Fresh
        } else {
            SqnCheck::Stale
        }
    }

    fn sqn_ms(&self) -> u64 {
        self.highest
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sqn(seq: u64, ind: usize) -> u64 {
        SqnLayout::PROFILE.join(seq, ind)
    }

    #[test]
    fn conversions() {
        assert_eq!(sqn_to_u64(&[0, 0, 0, 0, 1, 2]), 0x0102);
        assert_eq!(u64_to_sqn(0x0102), Some([0, 0, 0, 0, 1, 2]));
        assert_eq!(u64_to_sqn(SQN_MAX), Some([0xFF; 6]));
        assert_eq!(u64_to_sqn(SQN_MAX + 1), None);
        let l = SqnLayout::PROFILE;
        assert_eq!(
            (l.seq(0b1010_11111), l.ind(0b1010_11111)),
            (0b1010, 0b11111)
        );
        assert_eq!(l.join(0b1010, 0b11111), 0b1010_11111);
    }

    #[test]
    fn generator_cycles_the_index_and_batches_share_it() {
        let mut g = SqnGenerator::new(SqnLayout::PROFILE).unwrap();
        let a = sqn_to_u64(&g.next_sqn().unwrap());
        let b = sqn_to_u64(&g.next_sqn().unwrap());
        assert_eq!(
            (SqnLayout::PROFILE.seq(a), SqnLayout::PROFILE.ind(a)),
            (1, 1)
        );
        assert_eq!(
            (SqnLayout::PROFILE.seq(b), SqnLayout::PROFILE.ind(b)),
            (2, 2)
        );
        let c = sqn_to_u64(&g.next_sqn_in_batch().unwrap());
        assert_eq!(
            (SqnLayout::PROFILE.seq(c), SqnLayout::PROFILE.ind(c)),
            (3, 2)
        );
        assert_eq!(g.current(), c);
        for _ in 0..40 {
            g.next_sqn().unwrap();
        }
        assert!(SqnLayout::PROFILE.ind(g.current()) < 32);
        g.reset_to(sqn(100, 7)).unwrap();
        assert_eq!(sqn_to_u64(&g.next_sqn().unwrap()), sqn(101, 8));
    }

    #[test]
    fn generator_reports_exhaustion() {
        let mut g = SqnGenerator::from_sqn(SqnLayout::PROFILE, sqn((SQN_MAX >> 5) - 1, 0)).unwrap();
        assert!(g.next_sqn().is_ok());
        assert!(g.next_sqn().is_err());
        assert!(SqnGenerator::new(SqnLayout { ind_bits: 0 }).is_err());
    }

    #[test]
    fn general_scheme_rules() {
        // n = 8 bits of SEQ2 (p = 256), D = 4. SEQHE = SEQ1HE(=3) ‖ SEQ2HE.
        let seq = |s1: u64, s2: u64| (s1 << 8) | s2;
        // (i) SEQ2HE < GLC < SEQ2HE + p - D + 1: take GLC
        assert_eq!(next_seq_general(seq(3, 10), 50, 8, 4).unwrap(), seq(3, 50));
        // (ii) GLC <= SEQ2HE <= GLC + D - 1: the clock has not moved on (several batches in one tick): SEQHE + 1
        assert_eq!(next_seq_general(seq(3, 50), 50, 8, 4).unwrap(), seq(3, 51));
        assert_eq!(next_seq_general(seq(3, 52), 50, 8, 4).unwrap(), seq(3, 53));
        // (ii) second alternative: SEQ2HE + p - D + 1 <= GLC (SEQ2HE is just ahead of the clock across its wrap): 2 + 256 - 4 + 1 = 255
        assert_eq!(next_seq_general(seq(3, 2), 255, 8, 4).unwrap(), seq(3, 3));
        assert_eq!(next_seq_general(seq(3, 2), 254, 8, 4).unwrap(), seq(3, 254)); // one tick earlier rule (i) still applies
        // (iii) GLC + D - 1 < SEQ2HE: the clock wrapped, carry into SEQ1
        assert_eq!(next_seq_general(seq(3, 200), 5, 8, 4).unwrap(), seq(4, 5));
        // parameter checks
        assert!(next_seq_general(0, 256, 8, 4).is_err());
        assert!(next_seq_general(0, 0, 8, 0).is_err());
        assert!(next_seq_general(0, 0, 0, 1).is_err());
    }

    #[test]
    fn array_scheme_accepts_out_of_order_within_the_array() {
        let mut p = ArraySqnPolicy::profile();
        assert_eq!(p.check_and_accept(sqn(5, 3)), SqnCheck::Fresh);
        assert_eq!(p.sqn_ms(), sqn(5, 3));
        // a vector with a lower SEQ but a different index (generated earlier, used later) is fresh
        assert_eq!(p.check_and_accept(sqn(4, 2)), SqnCheck::Fresh);
        assert_eq!(p.sqn_ms(), sqn(5, 3), "SQNMS stays the highest accepted");
        // replay of either is stale, and so is anything not above the entry of its own index
        assert_eq!(p.check_and_accept(sqn(5, 3)), SqnCheck::Stale);
        assert_eq!(p.check_and_accept(sqn(4, 2)), SqnCheck::Stale);
        assert_eq!(p.check_and_accept(sqn(3, 3)), SqnCheck::Stale);
        // the same index with a larger SEQ is fresh again
        assert_eq!(p.check_and_accept(sqn(6, 3)), SqnCheck::Fresh);
        assert_eq!(p.sqn_ms(), sqn(6, 3));
    }

    #[test]
    fn wrap_around_protection_delta() {
        let mut p = ArraySqnPolicy::new(SqnLayout::PROFILE, 100, None).unwrap();
        assert_eq!(p.check_and_accept(sqn(100, 0)), SqnCheck::Fresh); // SEQ - SEQMS = 100 <= Δ
        let before = p.clone();
        assert_eq!(p.check_and_accept(sqn(201, 1)), SqnCheck::Stale); // 201 - 100 = 101 > Δ
        assert_eq!(p, before, "a stale SQN must not change the state");
        assert_eq!(p.check_and_accept(sqn(200, 1)), SqnCheck::Fresh);
    }

    #[test]
    fn age_limit() {
        let mut p = ArraySqnPolicy::new(SqnLayout::PROFILE, 1 << 28, Some(10)).unwrap();
        assert_eq!(p.check_and_accept(sqn(50, 0)), SqnCheck::Fresh);
        assert_eq!(p.check_and_accept(sqn(41, 1)), SqnCheck::Fresh); // SEQMS - SEQ = 9 < L
        assert_eq!(p.check_and_accept(sqn(40, 2)), SqnCheck::Stale); // 10 is not < L
    }

    #[test]
    fn state_round_trip() {
        let mut p = ArraySqnPolicy::profile();
        p.check_and_accept(sqn(7, 4));
        let (arr, hi) = (p.state().0.to_vec(), p.state().1);
        let mut q = ArraySqnPolicy::profile();
        q.restore(&arr, hi).unwrap();
        assert_eq!(p, q);
        assert!(q.restore(&arr[1..], hi).is_err());
    }
}
