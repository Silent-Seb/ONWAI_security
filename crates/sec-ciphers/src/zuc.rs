//! ZUC and the two algorithms built on it: 128-EEA3/NEA3 and 128-EIA3/NIA3.
//!
//! Written from the ETSI SAGE documents, not from another implementation:
//!
//! * ZUC: "ZUC Algorithm Specification" v1.6 (Document 2): clause 3 (LFSR, bit reorganisation, F, key loading, execution), tables 3.1 and 3.2.
//! * 128-EEA3 / 128-EIA3: "128-EEA3 and 128-EIA3 Specification" v1.8 (Document 1): clauses 3 and 4. TS 33.401 B.1.4 / B.2.4 and
//!   TS 33.501 D.2.1.4 / D.3.1.4 refer to that document.
//!
//! **Not constant time.** The S-boxes are table lookups (see the security note in the crate documentation).

use sec_core::Key128;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    Params,
    tables::{ZUC_S0, ZUC_S1},
};

/// The 31-bit modulus `2³¹ − 1` of the LFSR.
const P: u32 = 0x7FFF_FFFF;

/// The constants `d0 … d15` of clause 3.5 (15 bits each, written as in the specification).
const D: [u32; 16] = [
    0b100_0100_1101_0111,
    0b010_0110_1011_1100,
    0b110_0010_0110_1011,
    0b001_0011_0101_1110,
    0b101_0111_1000_1001,
    0b011_0101_1110_0010,
    0b111_0001_0011_0101,
    0b000_1001_1010_1111,
    0b100_1101_0111_1000,
    0b010_1111_0001_0011,
    0b110_1011_1100_0100,
    0b001_1010_1111_0001,
    0b101_1110_0010_0110,
    0b011_1100_0100_1101,
    0b111_1000_1001_1010,
    0b100_0111_1010_1100,
];

/// `a + b mod (2³¹ − 1)` for 31-bit `a`, `b` (informative note of clause 3.2: add, then fold the carry bit back in).
fn add_m(a: u32, b: u32) -> u32 {
    let c = a + b;
    (c & P) + (c >> 31)
}

/// Multiplication by `2^k` in GF(2³¹ − 1): a 31-bit cyclic left shift (informative note of clause 3.2).
fn mul_pow2(x: u32, k: u32) -> u32 {
    ((x << k) | (x >> (31 - k))) & P
}

fn l1(x: u32) -> u32 {
    x ^ x.rotate_left(2) ^ x.rotate_left(10) ^ x.rotate_left(18) ^ x.rotate_left(24)
}

fn l2(x: u32) -> u32 {
    x ^ x.rotate_left(8) ^ x.rotate_left(14) ^ x.rotate_left(22) ^ x.rotate_left(30)
}

/// The 32×32 S-box `S = (S0, S1, S2, S3)` with `S2 = S0`, `S3 = S1` (clause 3.4.1).
fn sbox(x: u32) -> u32 {
    let [x0, x1, x2, x3] = x.to_be_bytes();
    u32::from_be_bytes([
        ZUC_S0[usize::from(x0)],
        ZUC_S1[usize::from(x1)],
        ZUC_S0[usize::from(x2)],
        ZUC_S1[usize::from(x3)],
    ])
}

/// The ZUC state: LFSR cells `s0..s15` (31 bits each) and the nonlinear function's registers `R1`, `R2`.
struct Zuc {
    s: [u32; 16],
    r1: u32,
    r2: u32,
}

impl Drop for Zuc {
    fn drop(&mut self) {
        self.s.zeroize();
        self.r1.zeroize();
        self.r2.zeroize();
    }
}

impl Zuc {
    /// Key loading (clause 3.5) and the initialisation stage (3.6.1), then the first working-stage clock whose output is discarded (3.6.2).
    fn new(k: &[u8; 16], iv: &[u8; 16]) -> Self {
        let mut s = [0u32; 16];
        for (i, cell) in s.iter_mut().enumerate() {
            // s_i = k_i ‖ d_i ‖ iv_i  (8 + 15 + 8 = 31 bits)
            *cell = u32::from(k[i]) << 23 | D[i] << 8 | u32::from(iv[i]);
        }
        let mut z = Self { s, r1: 0, r2: 0 };
        for _ in 0..32 {
            let x = z.bit_reorganization();
            let w = z.f(x[0], x[1], x[2]);
            z.lfsr_init(w >> 1);
        }
        let x = z.bit_reorganization();
        z.f(x[0], x[1], x[2]); // output discarded
        z.lfsr_work();
        z
    }

    /// `v = 2¹⁵·s15 + 2¹⁷·s13 + 2²¹·s10 + 2²⁰·s4 + (1 + 2⁸)·s0 mod (2³¹ − 1)` (clause 3.2, step 1 of both modes).
    fn feedback(&self) -> u32 {
        let s = &self.s;
        let mut v = s[0];
        v = add_m(v, mul_pow2(s[0], 8));
        v = add_m(v, mul_pow2(s[4], 20));
        v = add_m(v, mul_pow2(s[10], 21));
        v = add_m(v, mul_pow2(s[13], 17));
        v = add_m(v, mul_pow2(s[15], 15));
        v
    }

    fn shift_in(&mut self, s16: u32) {
        // "if s16 = 0 then s16 = 2^31 - 1"
        let s16 = if s16 == 0 { P } else { s16 };
        self.s.copy_within(1.., 0);
        self.s[15] = s16;
    }

    /// LFSRWithInitialisationMode(u), clause 3.2.
    fn lfsr_init(&mut self, u: u32) {
        let v = self.feedback();
        self.shift_in(add_m(v, u));
    }

    /// LFSRWithWorkMode(), clause 3.2.
    fn lfsr_work(&mut self) {
        let v = self.feedback();
        self.shift_in(v);
    }

    /// Bitreorganization(), clause 3.3: `X0..X3` (`sH` = bits 30..15, `sL` = bits 15..0 of the 31-bit cell).
    fn bit_reorganization(&self) -> [u32; 4] {
        let s = &self.s;
        let h = |c: u32| c >> 15;
        let l = |c: u32| c & 0xFFFF;
        [
            h(s[15]) << 16 | l(s[14]),
            l(s[11]) << 16 | h(s[9]),
            l(s[7]) << 16 | h(s[5]),
            l(s[2]) << 16 | h(s[0]),
        ]
    }

    /// F(X0, X1, X2), clause 3.4: returns `W` and updates `R1`, `R2`.
    fn f(&mut self, x0: u32, x1: u32, x2: u32) -> u32 {
        let w = (x0 ^ self.r1).wrapping_add(self.r2);
        let w1 = self.r1.wrapping_add(x1);
        let w2 = self.r2 ^ x2;
        self.r1 = sbox(l1(w1 << 16 | w2 >> 16));
        self.r2 = sbox(l2(w2 << 16 | w1 >> 16));
        w
    }

    /// One keystream word (clause 3.6.2): `Z = F(X0, X1, X2) ⊕ X3`, then the LFSR is clocked in work mode.
    fn next_word(&mut self) -> u32 {
        let x = self.bit_reorganization();
        let z = self.f(x[0], x[1], x[2]) ^ x[3];
        self.lfsr_work();
        z
    }
}

/// `n` keystream words of ZUC (Document 2 clause 3.6) for the 128-bit key and initial vector, as in the ZUC test data
/// (Document 3 of the 128-EEA3/EIA3 set). [`crate::cipher`] and [`crate::mac`] build the IV for 128-EEA3 / 128-EIA3.
pub fn keystream(key: &Key128, iv: &[u8; 16], n: usize) -> Zeroizing<Vec<u32>> {
    let mut z = Zuc::new(key.expose(), iv);
    Zeroizing::new((0..n).map(|_| z.next_word()).collect())
}

/// The ZUC initial vector of 128-EEA3 (clause 3.3): `IV[0..4] = COUNT`, `IV[4] = BEARER ‖ DIRECTION ‖ 00₂`, `IV[5..8] = 0`,
/// and `IV[8..16] = IV[0..8]`.
pub fn eea3_iv(p: &Params) -> [u8; 16] {
    let h = p.header();
    let mut iv = [0u8; 16];
    iv[..5].copy_from_slice(&h[..5]);
    iv.copy_within(0..8, 8);
    iv
}

/// The ZUC initial vector of 128-EIA3 (clause 4.3): `IV[0..4] = COUNT`, `IV[4] = BEARER ‖ 000₂`, `IV[5..8] = 0`,
/// `IV[8] = IV[0] ⊕ (DIRECTION ≪ 7)`, `IV[9..14] = IV[1..6]`, `IV[14] = IV[6] ⊕ (DIRECTION ≪ 7)`, `IV[15] = IV[7]`.
pub fn eia3_iv(p: &Params) -> [u8; 16] {
    let h = p.header();
    let dir = p.direction.bit() << 7;
    let mut iv = [0u8; 16];
    iv[..4].copy_from_slice(&h[..4]);
    iv[4] = (p.bearer & 31) << 3; // BEARER ‖ 000₂ (DIRECTION is XORed in below, not part of IV[4])
    iv.copy_within(0..8, 8);
    iv[8] ^= dir;
    iv[14] ^= dir;
    iv
}

/// The first `ceil(bits / 8)` octets of the 128-EEA3 keystream (clauses 3.3 and 3.4). Unused bits of the last octet are zero.
pub(crate) fn eea3_keystream(key: &Key128, p: &Params, bits: usize) -> Zeroizing<Vec<u8>> {
    let z = keystream(key, &eea3_iv(p), bits.div_ceil(32));
    let mut ks = Zeroizing::new(Vec::with_capacity(z.len() * 4));
    for w in z.iter() {
        ks.extend_from_slice(&w.to_be_bytes());
    }
    ks.truncate(bits.div_ceil(8));
    crate::aes::clear_unused_bits(&mut ks, bits);
    ks
}

/// The 32-bit window `z_i = z[i] ‖ … ‖ z[i + 31]` of the keystream bit string (clause 4.4).
fn window(ks: &[u32], i: usize) -> u32 {
    let (w, t) = (i / 32, (i % 32) as u32);
    if t == 0 {
        ks[w]
    } else {
        ks[w] << t | ks[w + 1] >> (32 - t)
    }
}

/// 128-EIA3 (clauses 4.3 to 4.5): the 32-bit MAC of the first `bits` bits of `message`. Unused low bits of the last octet are ignored.
/// The IV is [`eia3_iv`].
pub(crate) fn eia3_mac(key: &Key128, p: &Params, message: &[u8], bits: usize) -> [u8; 4] {
    let iv = eia3_iv(p);

    // L = ceil(LENGTH / 32) + 2 words of keystream
    let l = bits.div_ceil(32) + 2;
    let ks = keystream(key, &iv, l);

    let mut t = 0u32;
    for i in 0..bits {
        let bit = u32::from(message[i / 8] >> (7 - i % 8) & 1);
        t ^= window(&ks, i) & 0u32.wrapping_sub(bit);
    }
    t ^= window(&ks, bits);
    (t ^ window(&ks, 32 * (l - 1))).to_be_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sbox_example_of_the_specification() {
        // ZUC specification example 8: S(0x12345678) = 0xF9C05A4E
        assert_eq!(sbox(0x1234_5678), 0xF9C0_5A4E);
    }

    #[test]
    fn d_constants_match_the_c_style_listing_in_the_specification() {
        // the specification prints the same constants in hexadecimal in its reference program (Appendix A)
        let hex = [
            0x44D7, 0x26BC, 0x626B, 0x135E, 0x5789, 0x35E2, 0x7135, 0x09AF, 0x4D78, 0x2F13, 0x6BC4,
            0x1AF1, 0x5E26, 0x3C4D, 0x789A, 0x47AC,
        ];
        assert_eq!(D, hex);
    }

    #[test]
    fn add_m_is_addition_modulo_2_pow_31_minus_1() {
        assert_eq!(add_m(P, 1), 1);
        assert_eq!(add_m(P - 1, 1), P);
        assert_eq!(add_m(5, 6), 11);
    }
}
