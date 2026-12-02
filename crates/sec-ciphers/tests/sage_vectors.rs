//! SNOW 3G, UEA2/UIA2 (= 128-EEA1/EIA1) and ZUC, 128-EEA3/EIA3 against the ETSI SAGE implementors' test data (`vectors/sage.json`,
//! extracted by `tools/extract_sage_vectors.py`).

use sec_ciphers::{CipherAlg, Direction, IntegrityAlg, Params, cipher, keystream, mac, sage};
use sec_core::{Key128, hex};
use serde_json::Value;

fn load() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/sage.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn sets<'a>(doc: &'a Value, name: &str, n: usize) -> &'a Vec<Value> {
    let v = doc[name].as_array().unwrap();
    assert_eq!(v.len(), n, "{name}: set count");
    v
}

fn bytes(v: &Value, name: &str) -> Vec<u8> {
    hex::decode(v[name].as_str().unwrap()).unwrap()
}

fn word(v: &Value) -> u32 {
    u32::from_be_bytes(hex::decode_array::<4>(v.as_str().unwrap(), "word").unwrap())
}

fn key(v: &Value) -> Key128 {
    Key128::from_hex(v["key"].as_str().unwrap(), "KEY").unwrap()
}

fn params(v: &Value) -> Params {
    Params::new(
        word(&v["count"]),
        v["bearer"].as_u64().unwrap() as u8,
        Direction::from_bit(v["direction"].as_u64().unwrap() as u8),
    )
    .unwrap()
}

fn bits(v: &Value) -> usize {
    v["bits"].as_u64().unwrap() as usize
}

#[test]
fn snow3g_keystream_sets() {
    let doc = load();
    for v in sets(&doc, "snow3g", 4) {
        let k: [u32; 4] = std::array::from_fn(|i| word(&v["k"][i]));
        let iv: [u32; 4] = std::array::from_fn(|i| word(&v["iv"][i]));
        let z = v["z"].as_object().unwrap();
        let n = z.keys().map(|k| k.parse::<usize>().unwrap()).max().unwrap();
        let ks = sage::snow3g_keystream(k, iv, n);
        for (i, expected) in z {
            let i: usize = i.parse().unwrap();
            assert_eq!(ks[i - 1], word(expected), "{} z{i}", v["id"]);
        }
    }
}

#[test]
fn uea2_sets_through_the_eea1_entry_point() {
    let doc = load();
    for v in sets(&doc, "uea2", 5) {
        let (k, p, n) = (key(v), params(v), bits(v));
        assert_eq!(
            *keystream(CipherAlg::Snow3g, &k, &p, n).unwrap(),
            bytes(v, "keystream"),
            "{} keystream",
            v["id"]
        );
        let mut buf = bytes(v, "plaintext");
        cipher(CipherAlg::Snow3g, &k, &p, &mut buf, n).unwrap();
        assert_eq!(buf, bytes(v, "ciphertext"), "{} encrypt", v["id"]);
        cipher(CipherAlg::Snow3g, &k, &p, &mut buf, n).unwrap();
        assert_eq!(buf, bytes(v, "plaintext"), "{} decrypt", v["id"]);
    }
}

#[test]
fn uia2_sets_with_a_free_fresh_value() {
    let doc = load();
    for v in sets(&doc, "uia2", 6) {
        let got = sage::uia2(
            &key(v),
            word(&v["count_i"]),
            word(&v["fresh"]),
            Direction::from_bit(v["direction"].as_u64().unwrap() as u8),
            &bytes(v, "message"),
            bits(v),
        )
        .unwrap();
        assert_eq!(got.to_vec(), bytes(v, "mac"), "{}", v["id"]);
    }
}

#[test]
fn eia1_equals_uia2_with_fresh_from_the_bearer() {
    // TS 33.401 B.2.2: FRESH = BEARER || 0^27
    let k = Key128::from_hex("2bd6459f82c5b300952c49104881ff48", "KEY").unwrap();
    let msg = b"EIA1 maps onto UIA2";
    for (count, bearer, dir) in [
        (0u32, 0u8, Direction::Uplink),
        (0x38a6_f056, 31, Direction::Downlink),
    ] {
        let p = Params::new(count, bearer, dir).unwrap();
        let a = mac(IntegrityAlg::Snow3g, &k, &p, msg, msg.len() * 8).unwrap();
        let b = sage::uia2(&k, count, u32::from(bearer) << 27, dir, msg, msg.len() * 8).unwrap();
        assert_eq!(a, b);
    }
}

#[test]
fn zuc_keystream_sets() {
    let doc = load();
    for v in sets(&doc, "zuc", 4) {
        let k = key(v);
        let iv: [u8; 16] = bytes(v, "iv").try_into().unwrap();
        let z = v["z"].as_object().unwrap();
        let n = z.keys().map(|k| k.parse::<usize>().unwrap()).max().unwrap();
        let ks = sage::zuc_keystream(&k, &iv, n);
        for (i, expected) in z {
            let i: usize = i.parse().unwrap();
            assert_eq!(ks[i - 1], word(expected), "{} z{i}", v["id"]);
        }
    }
}

#[test]
fn eea3_sets() {
    let doc = load();
    for v in sets(&doc, "eea3", 5) {
        let (k, p, n) = (key(v), params(v), bits(v));
        let mut buf = bytes(v, "plaintext");
        cipher(CipherAlg::Zuc, &k, &p, &mut buf, n).unwrap();
        assert_eq!(buf, bytes(v, "ciphertext"), "{} encrypt", v["id"]);
        cipher(CipherAlg::Zuc, &k, &p, &mut buf, n).unwrap();
        assert_eq!(buf, bytes(v, "plaintext"), "{} decrypt", v["id"]);
    }
}

#[test]
fn eia3_sets() {
    let doc = load();
    for v in sets(&doc, "eia3", 5) {
        let got = mac(
            IntegrityAlg::Zuc,
            &key(v),
            &params(v),
            &bytes(v, "message"),
            bits(v),
        )
        .unwrap();
        assert_eq!(got.to_vec(), bytes(v, "mac"), "{}", v["id"]);
    }
}

#[test]
fn the_independent_oracle_agrees_on_random_inputs() {
    // vectors/snow_zuc.json: tools/gen_snow_zuc_vectors.py, 20 lengths per algorithm, random keys, COUNT, BEARER, DIRECTION and
    // garbage in the unused bits of the data
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/snow_zuc.json");
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let ciphers = sets(&doc, "cipher", 40);
    let macs = sets(&doc, "mac", 40);
    for v in ciphers {
        let alg = CipherAlg::from_number(v["alg"].as_u64().unwrap() as u8).unwrap();
        let (k, p, n) = (key(v), params(v), bits(v));
        assert_eq!(
            *keystream(alg, &k, &p, n).unwrap(),
            bytes(v, "keystream"),
            "{} keystream",
            v["id"]
        );
        let mut buf = bytes(v, "plaintext");
        cipher(alg, &k, &p, &mut buf, n).unwrap();
        assert_eq!(buf, bytes(v, "ciphertext"), "{}", v["id"]);
    }
    for v in macs {
        let alg = IntegrityAlg::from_number(v["alg"].as_u64().unwrap() as u8).unwrap();
        let got = mac(alg, &key(v), &params(v), &bytes(v, "message"), bits(v)).unwrap();
        assert_eq!(got.to_vec(), bytes(v, "mac"), "{}", v["id"]);
    }
}

#[test]
fn uia2_rejects_a_message_shorter_than_its_bit_length_instead_of_panicking() {
    let k = Key128::new([7; 16]);
    assert!(matches!(
        sage::uia2(&k, 1, 2, Direction::Uplink, &[0; 3], 32),
        Err(sec_ciphers::Error::Length { .. })
    ));
}
