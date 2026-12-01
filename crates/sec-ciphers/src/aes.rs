//! The AES based algorithms: 128-EEA2/NEA2 (AES in CTR mode, TS 33.401 B.1.3) and 128-EIA2/NIA2 (AES in CMAC mode, B.2.3).
//!
//! AES itself comes from the RustCrypto `aes` crate. The CTR counter layout and the CMAC input layout are the 3GPP part and are
//! written here. CMAC is written out (NIST SP 800-38B) rather than taken from a crate because the 3GPP input is a *bit* string:
//! messages whose length is not a multiple of 8 bits are valid (TS 33.401 C.2 has such test sets) and byte-oriented CMAC
//! implementations cannot express them.

use aes::{
    Aes128,
    cipher::{Block, BlockCipherEncrypt, KeyInit},
};
use sec_core::Key128;
use zeroize::Zeroizing;

use crate::Params;

const BLOCK: usize = 16;

fn encrypt(cipher: &Aes128, x: &[u8; BLOCK]) -> [u8; BLOCK] {
    let mut b = Block::<Aes128>::from(*x);
    cipher.encrypt_block(&mut b);
    b.into()
}

/// The first `ceil(bits / 8)` octets of the 128-EEA2 keystream: AES-128 over the counter blocks `T1, T2, …` of B.1.3.
///
/// `T1` = `COUNT ‖ BEARER ‖ DIRECTION ‖ 0²⁶ ‖ 0⁶⁴`; the low 64 bits are incremented as a big-endian integer modulo 2⁶⁴.
/// Unused bits of the last octet are zero.
pub(crate) fn eea2_keystream(key: &Key128, p: &Params, bits: usize) -> Zeroizing<Vec<u8>> {
    let cipher = Aes128::new(key.expose().into());
    let mut t = [0u8; BLOCK];
    t[..8].copy_from_slice(&p.header());
    let octets = bits.div_ceil(8);
    let mut ks = Zeroizing::new(Vec::with_capacity(octets.div_ceil(BLOCK) * BLOCK));
    let mut counter: u64 = 0;
    while ks.len() < octets {
        t[8..].copy_from_slice(&counter.to_be_bytes());
        ks.extend_from_slice(&encrypt(&cipher, &t));
        counter = counter.wrapping_add(1);
    }
    ks.truncate(octets);
    clear_unused_bits(&mut ks, bits);
    ks
}

/// Sets the unused low bits of the last octet (bits beyond `bits`) to zero.
pub(crate) fn clear_unused_bits(data: &mut [u8], bits: usize) {
    if !bits.is_multiple_of(8)
        && let Some(last) = data.last_mut()
    {
        *last &= 0xFF << (8 - bits % 8);
    }
}

/// 128-EIA2 (NIST SP 800-38B CMAC over the bit string `M` of B.2.3), truncated to the 32 most significant bits.
///
/// `M` = `COUNT ‖ BEARER ‖ DIRECTION ‖ 0²⁶ ‖ MESSAGE[0..bits]`, so `Mlen` = `bits + 64`.
pub(crate) fn eia2_mac(key: &Key128, p: &Params, message: &[u8], bits: usize) -> [u8; 4] {
    let cipher = Aes128::new(key.expose().into());

    let mut m = Zeroizing::new(Vec::with_capacity(8 + message.len()));
    m.extend_from_slice(&p.header());
    m.extend_from_slice(message);
    clear_unused_bits(&mut m, bits + 64);
    let mlen = bits + 64;

    // Subkeys: L = E_K(0), K1 = dbl(L), K2 = dbl(K1)
    let l = encrypt(&cipher, &[0; BLOCK]);
    let k1 = dbl(&l);
    let k2 = dbl(&k1);

    // Split into n blocks; the last one is complete iff Mlen is a non-zero multiple of 128 (Mlen >= 64 here).
    let n = mlen.div_ceil(128);
    let last_complete = mlen.is_multiple_of(128);
    let mut c = [0u8; BLOCK];
    for i in 0..n - 1 {
        for (cb, mb) in c.iter_mut().zip(&m[i * BLOCK..(i + 1) * BLOCK]) {
            *cb ^= mb;
        }
        c = encrypt(&cipher, &c);
    }
    let tail = &m[(n - 1) * BLOCK..];
    let mut last = [0u8; BLOCK];
    last[..tail.len()].copy_from_slice(tail);
    if last_complete {
        xor_into(&mut last, &k1);
    } else {
        // pad with a single 1 bit followed by zeros (the unused bits are already zero)
        let r = mlen - (n - 1) * 128; // bits in the last block, 1..=127
        last[r / 8] |= 0x80 >> (r % 8);
        xor_into(&mut last, &k2);
    }
    xor_into(&mut c, &last);
    let t = encrypt(&cipher, &c);
    [t[0], t[1], t[2], t[3]]
}

fn xor_into(a: &mut [u8; BLOCK], b: &[u8; BLOCK]) {
    for (x, y) in a.iter_mut().zip(b) {
        *x ^= y;
    }
}

/// Multiplication by x in GF(2¹²⁸) with the CMAC constant `Rb` = 0x87 (the MSB is the first bit of the block).
fn dbl(b: &[u8; BLOCK]) -> [u8; BLOCK] {
    let mut out = [0u8; BLOCK];
    let mut carry = 0u8;
    for i in (0..BLOCK).rev() {
        out[i] = b[i] << 1 | carry;
        carry = b[i] >> 7;
    }
    out[BLOCK - 1] ^= 0x87 & 0u8.wrapping_sub(carry);
    out
}
