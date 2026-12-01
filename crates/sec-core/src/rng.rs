//! Randomness abstraction. Anything that needs random octets (RAND generation, ephemeral SUCI keys, nonces) takes a
//! [`Rng`], so tests and the verification tool can inject fixed values.
//!
//! An operating-system backed implementation is added with the first step that needs it (RAND generation / SUCI).

use sha2::{Digest, Sha256};

/// A source of random octets.
pub trait Rng {
    /// Fills `buf` with random octets.
    fn fill(&mut self, buf: &mut [u8]);

    /// Returns `N` random octets.
    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut b = [0u8; N];
        self.fill(&mut b);
        b
    }
}

/// Deterministic generator for tests and reproducible tool runs: SHA-256 over `seed ‖ block counter`.
/// **Not for production randomness.**
#[derive(Debug, Clone)]
pub struct DeterministicRng {
    seed: Vec<u8>,
    block: u64,
    buf: [u8; 32],
    used: usize,
}

impl DeterministicRng {
    /// A generator that always produces the same stream for the same seed.
    pub fn new(seed: &[u8]) -> Self {
        Self {
            seed: seed.to_vec(),
            block: 0,
            buf: [0; 32],
            used: 32,
        }
    }
}

impl Rng for DeterministicRng {
    fn fill(&mut self, out: &mut [u8]) {
        for o in out {
            if self.used == 32 {
                let mut h = Sha256::new();
                h.update(&self.seed);
                h.update(self.block.to_be_bytes());
                self.buf = h.finalize().into();
                self.block += 1;
                self.used = 0;
            }
            *o = self.buf[self.used];
            self.used += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_and_seed_dependent() {
        let a: [u8; 40] = DeterministicRng::new(b"seed").bytes();
        let b: [u8; 40] = DeterministicRng::new(b"seed").bytes();
        let c: [u8; 40] = DeterministicRng::new(b"other").bytes();
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(a[..32], a[32..40].repeat(4)[..32]);
    }
}
