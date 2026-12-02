//! TS 33.401 Annex C test data (reused for NEA2/NIA2 by TS 33.501 D.4) through the public API.

use sec_ciphers::{
    CipherAlg, Direction, Error, IntegrityAlg, Params, cipher, keystream, mac, verify_mac,
};
use sec_core::{Key128, hex};
use serde_json::Value;

fn load() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/ciphers.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn params(v: &Value) -> Params {
    let count =
        u32::from_be_bytes(hex::decode_array::<4>(v["count"].as_str().unwrap(), "COUNT").unwrap());
    Params::new(
        count,
        v["bearer"].as_u64().unwrap() as u8,
        Direction::from_bit(v["direction"].as_u64().unwrap() as u8),
    )
    .unwrap()
}

fn key(v: &Value) -> Key128 {
    Key128::from_hex(v["key"].as_str().unwrap(), "KEY").unwrap()
}

fn bytes(v: &Value, name: &str) -> Vec<u8> {
    hex::decode(v[name].as_str().unwrap()).unwrap()
}

#[test]
fn eea2_all_sets_encrypt_and_decrypt() {
    let doc = load();
    let sets = doc["eea2"].as_array().unwrap();
    assert_eq!(sets.len(), 6);
    for v in sets {
        let (k, p) = (key(v), params(v));
        let bits = v["bits"].as_u64().unwrap() as usize;
        let (pt, ct) = (bytes(v, "plaintext"), bytes(v, "ciphertext"));
        let mut buf = pt.clone();
        cipher(CipherAlg::Aes, &k, &p, &mut buf, bits).unwrap();
        assert_eq!(buf, ct, "{} encrypt", v["id"]);
        cipher(CipherAlg::Aes, &k, &p, &mut buf, bits).unwrap();
        assert_eq!(buf, pt, "{} decrypt", v["id"]);
    }
}

#[test]
fn eia2_all_sets() {
    let doc = load();
    let sets = doc["eia2"].as_array().unwrap();
    assert_eq!(sets.len(), 8);
    for v in sets {
        let (k, p) = (key(v), params(v));
        let bits = v["bits"].as_u64().unwrap() as usize;
        let msg = bytes(v, "message");
        let expected: [u8; 4] = bytes(v, "mac").try_into().unwrap();
        assert_eq!(
            mac(IntegrityAlg::Aes, &k, &p, &msg, bits).unwrap(),
            expected,
            "{}",
            v["id"]
        );
        assert!(verify_mac(IntegrityAlg::Aes, &k, &p, &msg, bits, &expected).unwrap());
        let mut bad = expected;
        bad[3] ^= 1;
        assert!(!verify_mac(IntegrityAlg::Aes, &k, &p, &msg, bits, &bad).unwrap());
    }
}

#[test]
fn eia2_ignores_unused_bits_of_the_last_octet() {
    // set C.2.1 is 58 bits: garbage in the 6 unused bits must not change the MAC
    let doc = load();
    let v = &doc["eia2"][0];
    let (k, p) = (key(v), params(v));
    let mut msg = bytes(v, "message");
    let good = mac(IntegrityAlg::Aes, &k, &p, &msg, 58).unwrap();
    *msg.last_mut().unwrap() |= 0x3F;
    assert_eq!(mac(IntegrityAlg::Aes, &k, &p, &msg, 58).unwrap(), good);
}

#[test]
fn every_flipped_message_bit_changes_the_mac() {
    let doc = load();
    let v = &doc["eia2"][2]; // C.2.3, 254 bits
    let (k, p) = (key(v), params(v));
    let msg = bytes(v, "message");
    let good = mac(IntegrityAlg::Aes, &k, &p, &msg, 254).unwrap();
    for bit in 0..254 {
        let mut m = msg.clone();
        m[bit / 8] ^= 0x80 >> (bit % 8);
        assert_ne!(
            mac(IntegrityAlg::Aes, &k, &p, &m, 254).unwrap(),
            good,
            "bit {bit}"
        );
    }
}

#[test]
fn every_input_changes_the_result() {
    let doc = load();
    let v = &doc["eia2"][1];
    let (k, p) = (key(v), params(v));
    let msg = bytes(v, "message");
    let good = mac(IntegrityAlg::Aes, &k, &p, &msg, 64).unwrap();
    let other = |p: Params| mac(IntegrityAlg::Aes, &k, &p, &msg, 64).unwrap();
    assert_ne!(
        other(Params {
            count: p.count ^ 1,
            ..p
        }),
        good
    );
    assert_ne!(
        other(Params {
            bearer: p.bearer ^ 1,
            ..p
        }),
        good
    );
    assert_ne!(
        other(Params {
            direction: Direction::from_bit(p.direction.bit() ^ 1),
            ..p
        }),
        good
    );
    // the length is part of the input as well
    assert_ne!(mac(IntegrityAlg::Aes, &k, &p, &msg, 63).unwrap(), good);
}

#[test]
fn keystream_is_a_prefix_property() {
    // LENGTH only affects the length of the keystream block, not its bits (B.1.1)
    let doc = load();
    let v = &doc["eea2"][5];
    let (k, p) = (key(v), params(v));
    let long = keystream(CipherAlg::Aes, &k, &p, 3861).unwrap();
    for bits in [1usize, 7, 8, 127, 128, 129, 1000, 3861] {
        let short = keystream(CipherAlg::Aes, &k, &p, bits).unwrap();
        let n = bits / 8;
        assert_eq!(short[..n], long[..n], "{bits}");
        assert_eq!(short.len(), bits.div_ceil(8));
        if !bits.is_multiple_of(8) {
            assert_eq!(short[n], long[n] & (0xFF << (8 - bits % 8)));
        }
    }
}

#[test]
fn counter_blocks_are_distinct() {
    // 300 blocks: the counter crosses the 8-bit boundary and no block repeats
    let doc = load();
    let v = &doc["eea2"][5];
    let (k, p) = (key(v), params(v));
    let ks = keystream(CipherAlg::Aes, &k, &p, 128 * 300).unwrap();
    let mut seen = std::collections::HashSet::new();
    assert!(ks.chunks(16).all(|b| seen.insert(b.to_vec())));
    assert_eq!(seen.len(), 300);
}

#[test]
fn eia2_agrees_with_a_library_cmac_on_whole_octets() {
    // Cross-check of the hand-written CMAC against the RustCrypto `cmac` crate for every length 0..=70 octets
    // (this covers the complete-last-block and the padded-last-block branches).
    use cmac::{Cmac, KeyInit, Mac};
    let k = Key128::from_hex("2bd6459f82c5b300952c49104881ff48", "KEY").unwrap();
    let p = Params::new(0xdead_beef, 0x15, Direction::Downlink).unwrap();
    let msg: Vec<u8> = (0..70u8)
        .map(|i| i.wrapping_mul(37).wrapping_add(11))
        .collect();
    for len in 0..=70usize {
        let mut m = Vec::new();
        m.extend_from_slice(&0xdead_beefu32.to_be_bytes());
        m.push(0x15 << 3 | 1 << 2);
        m.extend_from_slice(&[0, 0, 0]);
        m.extend_from_slice(&msg[..len]);
        let mut c = <Cmac<aes::Aes128> as KeyInit>::new(k.expose().into());
        c.update(&m);
        let full = c.finalize().into_bytes();
        assert_eq!(
            mac(IntegrityAlg::Aes, &k, &p, &msg[..len], len * 8).unwrap()[..],
            full[..4],
            "{len} octets"
        );
    }
}

#[test]
fn null_algorithms() {
    let k = Key128::new([0x11; 16]);
    let p = Params::new(5, 3, Direction::Uplink).unwrap();
    let mut data = *b"unchanged";
    cipher(CipherAlg::Null, &k, &p, &mut data, 72).unwrap();
    assert_eq!(&data, b"unchanged");
    assert_eq!(mac(IntegrityAlg::Null, &k, &p, &data, 72).unwrap(), [0; 4]);
    // B.0: the receiver does not check the MAC of EIA0
    assert!(verify_mac(IntegrityAlg::Null, &k, &p, &data, 72, &[1, 2, 3, 4]).unwrap());
}

#[test]
fn null_cipher_still_clears_unused_bits() {
    let k = Key128::new([0; 16]);
    let p = Params::new(0, 0, Direction::Uplink).unwrap();
    let mut data = [0xFF, 0xFF];
    cipher(CipherAlg::Null, &k, &p, &mut data, 12).unwrap();
    assert_eq!(data, [0xFF, 0xF0]);
}

#[test]
fn input_errors() {
    let k = Key128::new([0; 16]);
    assert_eq!(
        Params::new(0, 32, Direction::Uplink),
        Err(Error::InvalidBearer(32))
    );
    let p = Params::new(0, 31, Direction::Downlink).unwrap();
    let mut d = [0u8; 3];
    assert!(matches!(
        cipher(CipherAlg::Aes, &k, &p, &mut d, 8),
        Err(Error::Length {
            bits: 8,
            expected: 1,
            got: 3
        })
    ));
    assert!(matches!(
        mac(IntegrityAlg::Aes, &k, &p, &d, 25),
        Err(Error::Length { .. })
    ));
}

#[test]
fn eia1_all_sets() {
    // TS 33.401 C.4: 128-EIA1 (FRESH = BEARER || 0^27, B.2.2); TS 33.501 D.4.3 reuses the data for NIA1
    let doc = load();
    let sets = doc["eia1"].as_array().unwrap();
    assert_eq!(sets.len(), 7);
    for v in sets {
        let (k, p) = (key(v), params(v));
        let bits = v["bits"].as_u64().unwrap() as usize;
        let msg = bytes(v, "message");
        let expected: [u8; 4] = bytes(v, "mac").try_into().unwrap();
        assert_eq!(
            mac(IntegrityAlg::Snow3g, &k, &p, &msg, bits).unwrap(),
            expected,
            "{}",
            v["id"]
        );
        assert!(verify_mac(IntegrityAlg::Snow3g, &k, &p, &msg, bits, &expected).unwrap());
        let mut wrong = expected;
        wrong[3] ^= 1;
        assert!(!verify_mac(IntegrityAlg::Snow3g, &k, &p, &msg, bits, &wrong).unwrap());
    }
}

#[test]
fn names_and_numbers() {
    assert_eq!(CipherAlg::Aes.eps_name(), "128-EEA2");
    assert_eq!(CipherAlg::Aes.nr_name(), "128-NEA2");
    assert_eq!(CipherAlg::Null.eps_name(), "EEA0");
    assert_eq!(IntegrityAlg::Zuc.nr_name(), "128-NIA3");
    assert_eq!(IntegrityAlg::Null.nr_name(), "NIA0");
    assert_eq!(CipherAlg::Snow3g.to_string(), "128-EEA1/128-NEA1");
    for (i, a) in CipherAlg::ALL.iter().enumerate() {
        assert_eq!(usize::from(a.number()), i);
        for text in [
            i.to_string(),
            a.eps_name(),
            a.nr_name(),
            a.eps_name().to_lowercase(),
        ] {
            assert_eq!(CipherAlg::parse(&text), Some(*a), "{text}");
        }
    }
    for text in ["eea2", "NEA2", "128-eea2", "2", "128-NEA2"] {
        assert_eq!(CipherAlg::parse(text), Some(CipherAlg::Aes), "{text}");
    }
    assert_eq!(IntegrityAlg::parse("nia3"), Some(IntegrityAlg::Zuc));
    // an integrity name is not a ciphering name
    assert_eq!(CipherAlg::parse("eia2"), None);
    assert_eq!(CipherAlg::parse("4"), None);
    assert_eq!(CipherAlg::parse("eea"), None);
    assert_eq!(CipherAlg::from_number(9), Err(Error::UnknownAlgorithm(9)));
}
