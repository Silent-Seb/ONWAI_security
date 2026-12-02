//! Properties of the algorithms over random inputs: ciphering is an involution, the key stream does not depend on the data length beyond
//! its own length, every input of the MAC matters and unused bits never leak into the result: for AES, SNOW 3G and ZUC alike.

use proptest::prelude::*;
use sec_ciphers::{CipherAlg, Direction, IntegrityAlg, Params, cipher, keystream, mac, verify_mac};
use sec_core::Key128;

fn any_cipher() -> impl Strategy<Value = CipherAlg> {
    prop::sample::select(CipherAlg::ALL.to_vec())
}

fn real_cipher() -> impl Strategy<Value = CipherAlg> {
    prop::sample::select(vec![CipherAlg::Snow3g, CipherAlg::Aes, CipherAlg::Zuc])
}

fn real_integrity() -> impl Strategy<Value = IntegrityAlg> {
    prop::sample::select(vec![
        IntegrityAlg::Snow3g,
        IntegrityAlg::Aes,
        IntegrityAlg::Zuc,
    ])
}

fn params() -> impl Strategy<Value = Params> {
    (any::<u32>(), 0u8..32, any::<bool>()).prop_map(|(count, bearer, ul)| {
        Params::new(
            count,
            bearer,
            if ul {
                Direction::Uplink
            } else {
                Direction::Downlink
            },
        )
        .unwrap()
    })
}

/// A message and a bit length that fits it.
fn message() -> impl Strategy<Value = (Vec<u8>, usize)> {
    prop::collection::vec(any::<u8>(), 0..300).prop_flat_map(|d| {
        let max = d.len() * 8;
        let min = max.saturating_sub(7);
        (Just(d), min..=max)
    })
}

fn clear_unused(data: &mut [u8], bits: usize) {
    if !bits.is_multiple_of(8) {
        let last = bits / 8;
        data[last] &= 0xFFu8 << (8 - bits % 8);
    }
}

proptest! {
    #[test]
    fn ciphering_twice_gives_the_data_back(alg in any_cipher(), key in any::<[u8; 16]>(), p in params(), (data, bits) in message()) {
        let key = Key128::new(key);
        let mut buf = data.clone();
        cipher(alg, &key, &p, &mut buf, bits).unwrap();
        cipher(alg, &key, &p, &mut buf, bits).unwrap();
        let mut expect = data;
        clear_unused(&mut expect, bits);
        prop_assert_eq!(buf, expect);
    }

    #[test]
    fn the_key_stream_is_a_prefix_of_a_longer_one(alg in real_cipher(), key in any::<[u8; 16]>(), p in params(), short in 1usize..400, extra in 0usize..400) {
        let key = Key128::new(key);
        let a = keystream(alg, &key, &p, short).unwrap();
        let b = keystream(alg, &key, &p, short + extra).unwrap();
        let whole = short / 8;
        prop_assert_eq!(&a[..whole], &b[..whole]);
        prop_assert_eq!(b.len(), (short + extra).div_ceil(8));
    }

    #[test]
    fn ciphertext_differs_from_plaintext(alg in real_cipher(), key in any::<[u8; 16]>(), p in params(), data in prop::collection::vec(any::<u8>(), 16..64)) {
        let key = Key128::new(key);
        let mut buf = data.clone();
        cipher(alg, &key, &p, &mut buf, data.len() * 8).unwrap();
        prop_assert_ne!(buf, data);
    }

    #[test]
    fn the_mac_verifies_and_every_input_matters(alg in real_integrity(), key in any::<[u8; 16]>(), p in params(), (data, bits) in message(), flip in any::<prop::sample::Index>()) {
        let k = Key128::new(key);
        let m = mac(alg, &k, &p, &data, bits).unwrap();
        prop_assert_eq!(mac(alg, &k, &p, &data, bits).unwrap(), m, "deterministic");
        prop_assert!(verify_mac(alg, &k, &p, &data, bits, &m).unwrap());
        // another count, bearer, direction or key gives another MAC (a collision has probability 2^-32 per case)
        let other_count = Params { count: p.count ^ 1, ..p };
        prop_assert!(!verify_mac(alg, &k, &other_count, &data, bits, &m).unwrap());
        let other_bearer = Params { bearer: (p.bearer + 1) % 32, ..p };
        prop_assert!(!verify_mac(alg, &k, &other_bearer, &data, bits, &m).unwrap());
        let other_dir = Params { direction: Direction::from_bit(p.direction.bit() ^ 1), ..p };
        prop_assert!(!verify_mac(alg, &k, &other_dir, &data, bits, &m).unwrap());
        let mut wrong = key;
        wrong[0] ^= 1;
        prop_assert!(!verify_mac(alg, &Key128::new(wrong), &p, &data, bits, &m).unwrap());
        // a flipped message bit inside `bits` changes it; the unused bits of the last octet do not
        if bits > 0 {
            let bit = flip.index(bits);
            let mut d = data.clone();
            d[bit / 8] ^= 0x80 >> (bit % 8);
            prop_assert!(!verify_mac(alg, &k, &p, &d, bits, &m).unwrap());
        }
        if !bits.is_multiple_of(8) {
            let mut d = data.clone();
            *d.last_mut().unwrap() ^= 1;
            prop_assert!(verify_mac(alg, &k, &p, &d, bits, &m).unwrap(), "unused low bit must not matter");
        }
    }

    #[test]
    fn the_null_algorithms_do_nothing(key in any::<[u8; 16]>(), p in params(), (data, bits) in message()) {
        let k = Key128::new(key);
        prop_assert_eq!(mac(IntegrityAlg::Null, &k, &p, &data, bits).unwrap(), [0; 4]);
        // EIA0 / NIA0: the receiver does not check, whatever the received value is
        prop_assert!(verify_mac(IntegrityAlg::Null, &k, &p, &data, bits, &[1, 2, 3, 4]).unwrap());
        let ks = keystream(CipherAlg::Null, &k, &p, bits).unwrap();
        prop_assert!(ks.iter().all(|&b| b == 0));
    }

    #[test]
    fn a_wrong_length_is_an_error_not_a_panic(alg in real_cipher(), ialg in real_integrity(), key in any::<[u8; 16]>(), p in params(), data in prop::collection::vec(any::<u8>(), 0..40), bits in 0usize..400) {
        let k = Key128::new(key);
        let mut d = data.clone();
        let r = cipher(alg, &k, &p, &mut d, bits);
        prop_assert_eq!(r.is_ok(), bits.div_ceil(8) == data.len());
        let m = mac(ialg, &k, &p, &data, bits);
        prop_assert_eq!(m.is_ok(), bits.div_ceil(8) == data.len());
    }
}
