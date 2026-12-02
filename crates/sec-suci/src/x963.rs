//! The ANSI-X9.63 key derivation function (SECG SEC 1 version 2, §3.6.1) with SHA-256, as profiles A and B of TS 33.501
//! C.3.4 require.
//!
//! `K = Hash(Z ‖ Counter ‖ SharedInfo)` for `Counter = 0x00000001, 0x00000002, …` (32-bit big endian), the blocks concatenated
//! and cut to the requested length. In the profiles `Z` is the Diffie-Hellman shared secret and `SharedInfo` is SharedInfo1,
//! the octet string of the ephemeral public key (SharedInfo1 ‖ SharedInfo2 with SharedInfo2 empty).

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::Error;

/// Derives `len` octets. `len` must be at most `32 · (2³² − 1)` (SEC 1: `keydatalen < hashlen · (2³² − 1)`).
pub fn kdf(z: &[u8], shared_info: &[u8], len: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
    let blocks = len.div_ceil(32);
    if blocks > u32::MAX as usize {
        return Err(Error::InvalidInput("X9.63 output too long"));
    }
    let mut out = Zeroizing::new(Vec::with_capacity(blocks * 32));
    for counter in 1..=blocks as u32 {
        let mut h = Sha256::new();
        h.update(z);
        h.update(counter.to_be_bytes());
        h.update(shared_info);
        out.extend_from_slice(&h.finalize());
    }
    out.truncate(len);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sec_core::hex;

    #[test]
    fn lengths_and_first_block() {
        // one block is exactly SHA-256(Z ‖ 00000001 ‖ SharedInfo)
        let z = [0x11u8; 32];
        let k = kdf(&z, b"info", 32).unwrap();
        let mut input = z.to_vec();
        input.extend_from_slice(&[0, 0, 0, 1]);
        input.extend_from_slice(b"info");
        assert_eq!(&k[..], Sha256::digest(&input).as_slice());
        // longer output extends, never changes, the earlier octets
        let long = kdf(&z, b"info", 70).unwrap();
        assert_eq!(long.len(), 70);
        assert_eq!(&long[..32], &k[..]);
        assert_eq!(kdf(&z, b"info", 5).unwrap()[..], k[..5]);
        assert!(kdf(&z, b"info", 0).unwrap().is_empty());
    }

    #[test]
    fn second_block_uses_counter_two() {
        let k = kdf(b"z", b"", 64).unwrap();
        let expect = Sha256::digest([b'z', 0, 0, 0, 2]);
        assert_eq!(hex::encode(&k[32..]), hex::encode(&expect));
    }
}
