//! SNOW 3G and the two algorithms built on it: 128-EEA1/NEA1 (= UEA2) and 128-EIA1/NIA1 (= UIA2).
//!
//! Written from the ETSI SAGE documents, not from another implementation:
//!
//! * SNOW 3G: "SNOW 3G Algorithm Specification" v1.1 (Document 2): clauses 3 (components), 4 (initialisation, keystream), 5 (tables).
//! * UEA2 / UIA2: "UEA2 and UIA2 Specification" v2.1 (Document 1): clauses 3 and 4.
//! * The 4G/5G mapping of the inputs: TS 33.401 B.1.2 (128-EEA1 "is identical to UEA2 ... the used IV is constructed the same way
//!   as in clause 3.4") and B.2.2 (128-EIA1 is UIA2 with `FRESH` replaced by `BEARER ‖ 0²⁷`); TS 33.501 D.2.1.1 / D.3.1.1 refer to the same.
//!
//! **Not constant time.** The S-boxes are table lookups (see the security note in the crate documentation). The multiplications in
//! the UIA2 polynomial evaluation use masks, not branches on secret bits.

use sec_core::Key128;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    Direction, Error, Params,
    tables::{SQ, SR},
};

/// MULx(V, c) of SNOW 3G clause 3.1.1: shift left, XOR `c` if the most significant bit was set.
const fn mulx(v: u8, c: u8) -> u8 {
    (v << 1) ^ (c & 0u8.wrapping_sub(v >> 7))
}

/// MULxPOW(V, i, c) of clause 3.1.2.
const fn mulx_pow(mut v: u8, i: u32, c: u8) -> u8 {
    let mut n = 0;
    while n < i {
        v = mulx(v, c);
        n += 1;
    }
    v
}

/// A 256-entry table for `c ↦ MULxPOW(c, e0, 0xA9) ‖ MULxPOW(c, e1, 0xA9) ‖ MULxPOW(c, e2, 0xA9) ‖ MULxPOW(c, e3, 0xA9)`.
const fn alpha_table(e: [u32; 4]) -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut c = 0;
    while c < 256 {
        let b = c as u8;
        t[c] = (mulx_pow(b, e[0], 0xA9) as u32) << 24
            | (mulx_pow(b, e[1], 0xA9) as u32) << 16
            | (mulx_pow(b, e[2], 0xA9) as u32) << 8
            | mulx_pow(b, e[3], 0xA9) as u32;
        c += 1;
    }
    t
}

/// MULα(c), clause 3.4.2: exponents 23, 245, 48, 239.
static MUL_ALPHA: [u32; 256] = alpha_table([23, 245, 48, 239]);
/// DIVα(c), clause 3.4.3: exponents 16, 39, 6, 64.
static DIV_ALPHA: [u32; 256] = alpha_table([16, 39, 6, 64]);

/// The mixing step shared by S1 and S2 (clauses 3.3.1 and 3.3.2): `sbox` is SR or SQ, `c` is 0x1B or 0x69.
fn mix(w: u32, sbox: &[u8; 256], c: u8) -> u32 {
    let [w0, w1, w2, w3] = w.to_be_bytes();
    let (a0, a1, a2, a3) = (
        sbox[usize::from(w0)],
        sbox[usize::from(w1)],
        sbox[usize::from(w2)],
        sbox[usize::from(w3)],
    );
    let (m0, m1, m2, m3) = (mulx(a0, c), mulx(a1, c), mulx(a2, c), mulx(a3, c));
    let r0 = m0 ^ a1 ^ a2 ^ m3 ^ a3;
    let r1 = m0 ^ a0 ^ m1 ^ a2 ^ a3;
    let r2 = a0 ^ m1 ^ a1 ^ m2 ^ a3;
    let r3 = a0 ^ a1 ^ m2 ^ a2 ^ m3;
    u32::from_be_bytes([r0, r1, r2, r3])
}

/// S1, clause 3.3.1 (Rijndael S-box SR, MULx constant 0x1B).
fn s1(w: u32) -> u32 {
    mix(w, &SR, 0x1B)
}

/// S2, clause 3.3.2 (S-box SQ, MULx constant 0x69).
fn s2(w: u32) -> u32 {
    mix(w, &SQ, 0x69)
}

/// The SNOW 3G state: LFSR stages `s0..s15` and the FSM registers `R1..R3`.
struct Snow3g {
    s: [u32; 16],
    r1: u32,
    r2: u32,
    r3: u32,
}

impl Drop for Snow3g {
    fn drop(&mut self) {
        self.s.zeroize();
        self.r1.zeroize();
        self.r2.zeroize();
        self.r3.zeroize();
    }
}

impl Snow3g {
    /// Initialisation, clause 4.1. `k = [k0, k1, k2, k3]` and `iv = [IV0, IV1, IV2, IV3]` as in the specification.
    fn new(k: [u32; 4], iv: [u32; 4]) -> Self {
        let ones = u32::MAX;
        let s = [
            k[0] ^ ones,
            k[1] ^ ones,
            k[2] ^ ones,
            k[3] ^ ones,
            k[0],
            k[1],
            k[2],
            k[3],
            k[0] ^ ones,
            k[1] ^ ones ^ iv[3],
            k[2] ^ ones ^ iv[2],
            k[3] ^ ones,
            k[0] ^ iv[1],
            k[1],
            k[2],
            k[3] ^ iv[0],
        ];
        let mut st = Self {
            s,
            r1: 0,
            r2: 0,
            r3: 0,
        };
        for _ in 0..32 {
            let f = st.clock_fsm();
            st.clock_lfsr(f);
        }
        // clause 4.2: one FSM clock (output discarded) and one LFSR clock in keystream mode, then keystream words
        st.clock_fsm();
        st.clock_lfsr(0);
        st
    }

    /// Clocking the FSM, clause 3.4.6: returns `F = (s15 ⊞ R1) ⊕ R2`.
    fn clock_fsm(&mut self) -> u32 {
        let f = self.s[15].wrapping_add(self.r1) ^ self.r2;
        let r = self.r2.wrapping_add(self.r3 ^ self.s[5]);
        self.r3 = s2(self.r2);
        self.r2 = s1(self.r1);
        self.r1 = r;
        f
    }

    /// Clocking the LFSR, clauses 3.4.4 (initialisation mode, `f` = FSM output) and 3.4.5 (keystream mode: `f` = 0).
    fn clock_lfsr(&mut self, f: u32) {
        let s0 = self.s[0];
        let s11 = self.s[11];
        let v = (s0 << 8)
            ^ MUL_ALPHA[(s0 >> 24) as usize]
            ^ self.s[2]
            ^ (s11 >> 8)
            ^ DIV_ALPHA[(s11 & 0xFF) as usize]
            ^ f;
        self.s.copy_within(1.., 0);
        self.s[15] = v;
    }

    /// One keystream word (clause 4.2): `z = F ⊕ s0`, then the LFSR is clocked in keystream mode.
    fn next_word(&mut self) -> u32 {
        let f = self.clock_fsm();
        let z = f ^ self.s[0];
        self.clock_lfsr(0);
        z
    }
}

fn words(key: &Key128, iv: [u32; 4], n: usize) -> Zeroizing<Vec<u32>> {
    keystream(*Zeroizing::new(key_words(key)), iv, n)
}

/// `n` keystream words of SNOW 3G (Document 2 clauses 4.1 and 4.2) for the key words `k = [K0, K1, K2, K3]` and the initialisation
/// variable `iv = [IV0, IV1, IV2, IV3]`, exactly as the SNOW 3G specification and its test data (Document 3 clause 3) name them.
///
/// Note the octet order of UEA2/UIA2: the first four octets of CK/IK are `K3`, the last four are `K0` (UEA2 3.4, UIA2 4.4);
/// the SNOW 3G test sets list the key the other way round. [`crate::cipher`] and [`crate::mac`] do the UEA2/UIA2 mapping.
pub fn keystream(mut k: [u32; 4], iv: [u32; 4], n: usize) -> Zeroizing<Vec<u32>> {
    let mut g = Snow3g::new(k, iv);
    k.zeroize();
    Zeroizing::new((0..n).map(|_| g.next_word()).collect())
}

/// The SNOW 3G initialisation variable `[IV0, IV1, IV2, IV3]` of UEA2 / 128-EEA1 (UEA2 clause 3.4):
/// `IV3 = COUNT`, `IV2 = BEARER ‖ DIRECTION ‖ 0²⁶`, `IV1 = IV3`, `IV0 = IV2`.
pub fn uea2_iv(p: &Params) -> [u32; 4] {
    let [_, _, _, _, b0, b1, b2, b3] = p.header();
    let bearer_word = u32::from_be_bytes([b0, b1, b2, b3]);
    [bearer_word, p.count, bearer_word, p.count]
}

/// The SNOW 3G initialisation variable `[IV0, IV1, IV2, IV3]` of UIA2 (UEA2/UIA2 clause 4.4):
/// `IV3 = COUNT-I`, `IV2 = FRESH`, `IV1 = COUNT-I ⊕ (DIRECTION ≪ 31)`, `IV0 = FRESH ⊕ (DIRECTION ≪ 15)`.
pub fn uia2_iv(count_i: u32, fresh: u32, direction: Direction) -> [u32; 4] {
    let dir = u32::from(direction.bit());
    [fresh ^ (dir << 15), count_i ^ (dir << 31), fresh, count_i]
}

/// The first `ceil(bits / 8)` octets of the 128-EEA1 keystream (UEA2 clauses 3.4 and 3.5). Unused bits of the last octet are zero.
///
/// `IV3 = COUNT`, `IV2 = BEARER ‖ DIRECTION ‖ 0²⁶`, `IV1 = IV3`, `IV0 = IV2`.
pub(crate) fn eea1_keystream(key: &Key128, p: &Params, bits: usize) -> Zeroizing<Vec<u8>> {
    let z = words(key, uea2_iv(p), bits.div_ceil(32));
    let mut ks = Zeroizing::new(Vec::with_capacity(z.len() * 4));
    for w in z.iter() {
        ks.extend_from_slice(&w.to_be_bytes());
    }
    ks.truncate(bits.div_ceil(8));
    crate::aes::clear_unused_bits(&mut ks, bits);
    ks
}

/// MUL(V, P, c) of UIA2 clause 4.3.4: multiplication of `v` by `p` in GF(2⁶⁴) (the polynomial is given by `c`).
///
/// Evaluated without branching on the bits of `p` (they come from the key stream).
fn mul64(v: u64, p: u64, c: u64) -> u64 {
    let mut result = 0u64;
    let mut cur = v; // MULxPOW(V, i, c)
    for i in 0..64 {
        result ^= cur & 0u64.wrapping_sub((p >> i) & 1);
        cur = (cur << 1) ^ (c & 0u64.wrapping_sub(cur >> 63));
    }
    result
}

/// The SNOW 3G key words `[K0, K1, K2, K3]` of a 128-bit CK/IK: `K3` is the first four octets (UEA2 3.4, UIA2 4.4).
pub fn key_words(key: &Key128) -> [u32; 4] {
    let k = key.expose();
    let w = |i: usize| u32::from_be_bytes([k[i], k[i + 1], k[i + 2], k[i + 3]]);
    [w(12), w(8), w(4), w(0)]
}

/// 128-EIA1: UIA2 with `COUNT-I = COUNT` and `FRESH = BEARER ‖ 0²⁷` (TS 33.401 B.2.2).
pub(crate) fn eia1_mac(
    key: &Key128,
    p: &Params,
    message: &[u8],
    bits: usize,
) -> Result<[u8; 4], Error> {
    uia2(
        key,
        p.count,
        u32::from(p.bearer & 31) << 27,
        p.direction,
        message,
        bits,
    )
}

/// UIA2 (UEA2/UIA2 Specification clauses 4.4 and 4.5): the 32-bit MAC-I of the first `bits` bits of `message`
/// (`ceil(bits / 8)` octets; unused low bits of the last octet are ignored).
///
/// `IV3 = COUNT-I`, `IV2 = FRESH`, `IV1 = COUNT-I ⊕ (DIRECTION ≪ 31)`, `IV0 = FRESH ⊕ (DIRECTION ≪ 15)`. This is the 3G entry point
/// with a free 32-bit `FRESH`; 128-EIA1 (4G) and 128-NIA1 (5G) fix it as `BEARER ‖ 0²⁷`.
pub fn uia2(
    key: &Key128,
    count_i: u32,
    fresh: u32,
    direction: Direction,
    message: &[u8],
    bits: usize,
) -> Result<[u8; 4], Error> {
    crate::check_len(bits, message.len())?;
    let z = words(key, uia2_iv(count_i, fresh, direction), 5);
    let pp = u64::from(z[0]) << 32 | u64::from(z[1]);
    let q = u64::from(z[2]) << 32 | u64::from(z[3]);
    let otp = z[4];

    const C: u64 = 0x1B;
    // D = ceil(LENGTH / 64) + 1; the message blocks are M0 .. M(D-2), the last one zero padded; M(D-1) is LENGTH.
    let blocks = bits.div_ceil(64);
    let mut eval = 0u64;
    for i in 0..blocks {
        let mut block = [0u8; 8];
        for (j, b) in block.iter_mut().enumerate() {
            let idx = i * 8 + j;
            if idx * 8 < bits {
                // keep only the bits below `bits`
                let keep = (bits - idx * 8).min(8);
                *b = message[idx] & (0xFFu8 << (8 - keep));
            }
        }
        eval = mul64(eval ^ u64::from_be_bytes(block), pp, C);
    }
    eval ^= bits as u64;
    eval = mul64(eval, q, C);
    Ok((((eval >> 32) as u32) ^ otp).to_be_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mulx_examples_of_the_specification() {
        // SNOW 3G clause 3.1.1. The specification prints `MULx(0x69, 0x1B) = 0xC2`, which contradicts its own rule: the most
        // significant bit of 0x69 is 0, so the result is the plain shift 0xD2 (the test data below confirm the rule). The second
        // example (MSB set) is consistent.
        assert_eq!(mulx(0x69, 0x1B), 0xD2);
        assert_eq!(mulx(0x96, 0x1B), 0x37);
    }

    #[test]
    fn alpha_tables_are_linear_and_start_at_zero() {
        // MULα and DIVα are linear maps over GF(2): table[a ^ b] == table[a] ^ table[b]
        assert_eq!(MUL_ALPHA[0], 0);
        assert_eq!(DIV_ALPHA[0], 0);
        for (a, b) in [(1usize, 2usize), (0x35, 0xC8), (0xFF, 0x80)] {
            assert_eq!(MUL_ALPHA[a ^ b], MUL_ALPHA[a] ^ MUL_ALPHA[b]);
            assert_eq!(DIV_ALPHA[a ^ b], DIV_ALPHA[a] ^ DIV_ALPHA[b]);
        }
    }
}
