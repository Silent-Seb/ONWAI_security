//! The `Keccak-f[1600]` permutation used by TUAK (TS 35.231 Annex C, from the Keccak reference specification).
//!
//! The state is a 5×5 array of 64-bit lanes `a[x][y]`, stored at index `x + 5y`. The string `s` of the specification maps
//! to it by `s[64(5y + x) + z] = a[x][y][z]`, so the 200-octet state in "test data order" (bit `s[i]` is bit `i mod 8` of
//! octet `i / 8`, TS 35.233 clause 5.2) is the lanes in little-endian byte order.
//!
//! One round is `ι ∘ χ ∘ π ∘ ρ ∘ θ`; there are 24 rounds with round constants from the LFSR
//! `x^8 + x^6 + x^5 + x^4 + 1` (computed at compile time below and checked against the test data).

/// Number of octets of the `Keccak-f[1600]` state.
pub const STATE_BYTES: usize = 200;

/// Rotation offsets `(t + 1)(t + 2)/2 mod 64` of ρ, indexed `x + 5y` (TS 35.231 Annex C table).
const RHO: [u32; 25] = [
    0, 1, 62, 28, 27, //
    36, 44, 6, 55, 20, //
    3, 10, 43, 25, 39, //
    41, 45, 15, 21, 8, //
    18, 2, 61, 56, 14,
];

/// `RC[ir]`: bit `2^j - 1` of lane (0,0) is `rc[j + 7 ir]` for `0 <= j <= 6`, where `rc[t]` is the constant term of
/// `x^t mod (x^8 + x^6 + x^5 + x^4 + 1)` over GF(2).
const RC: [u64; 24] = {
    let mut rc = [0u64; 24];
    let mut reg: u8 = 1; // coefficients of x^0 .. x^7; starts at x^0
    let mut ir = 0;
    while ir < 24 {
        let mut j = 0;
        while j < 7 {
            if reg & 1 == 1 {
                rc[ir] |= 1u64 << ((1u32 << j) - 1);
            }
            let overflow = reg & 0x80 != 0; // multiply by x; x^8 = x^6 + x^5 + x^4 + 1
            reg <<= 1;
            if overflow {
                reg ^= 0x71;
            }
            j += 1;
        }
        ir += 1;
    }
    rc
};

/// Applies the permutation once to the lanes.
fn permute(a: &mut [u64; 25]) {
    for rc in RC {
        // θ
        let mut c = [0u64; 5];
        for (x, cx) in c.iter_mut().enumerate() {
            *cx = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[x + 5 * y] ^= d;
            }
        }
        // ρ and π: b[y][2x + 3y] = rot(a[x][y], r[x][y])
        let mut b = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                b[y + 5 * ((2 * x + 3 * y) % 5)] = a[x + 5 * y].rotate_left(RHO[x + 5 * y]);
            }
        }
        // χ
        for y in 0..5 {
            for x in 0..5 {
                a[x + 5 * y] = b[x + 5 * y] ^ (!b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
            }
        }
        // ι
        a[0] ^= rc;
    }
}

/// Applies `Keccak-f[1600]` `iterations` times to a 200-octet state in test-data order.
pub fn keccak_f1600(state: &mut [u8; STATE_BYTES], iterations: u32) {
    let mut lanes = [0u64; 25];
    let (chunks, _) = state.as_chunks::<8>();
    for (lane, chunk) in lanes.iter_mut().zip(chunks) {
        *lane = u64::from_le_bytes(*chunk);
    }
    for _ in 0..iterations {
        permute(&mut lanes);
    }
    let (chunks, _) = state.as_chunks_mut::<8>();
    for (lane, chunk) in lanes.iter().zip(chunks) {
        *chunk = lane.to_le_bytes();
    }
    zeroize::Zeroize::zeroize(&mut lanes);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_constants_are_the_keccak_ones() {
        // The first and last constants of `Keccak-f[1600]` and a few in between (rc bits from the LFSR).
        assert_eq!(RC[0], 0x0000_0000_0000_0001);
        assert_eq!(RC[1], 0x0000_0000_0000_8082);
        assert_eq!(RC[2], 0x8000_0000_0000_808a);
        assert_eq!(RC[3], 0x8000_0000_8000_8000);
        assert_eq!(RC[23], 0x8000_0000_8000_8008);
    }

    #[test]
    fn permutation_of_the_zero_state() {
        // Well-known first lane of `Keccak-f[1600]` applied to the all-zero state.
        let mut s = [0u8; STATE_BYTES];
        keccak_f1600(&mut s, 1);
        assert_eq!(&s[..8], &0xF125_8F79_40E1_DDE7u64.to_le_bytes());
        // zero iterations leave the state alone
        let mut z = [0u8; STATE_BYTES];
        keccak_f1600(&mut z, 0);
        assert_eq!(z, [0u8; STATE_BYTES]);
    }
}
