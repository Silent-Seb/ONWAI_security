//! TS 33.501 Annex C.4 test data (vectors/suci_spec.json) through the ECIES layer: every intermediate value the
//! specification lists, in both directions.

use sec_core::hex;
use sec_suci::{
    Error,
    ecies::{self, PrivateKey, Profile},
};
use serde_json::Value;

fn cases() -> Vec<Value> {
    let path = format!(
        "{}/../../vectors/suci_spec.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    doc["cases"].as_array().unwrap().clone()
}

fn h(c: &Value, k: &str) -> Vec<u8> {
    hex::decode(c[k].as_str().unwrap_or_else(|| panic!("{k} missing"))).unwrap()
}

fn profile(c: &Value) -> Option<Profile> {
    match c["scheme"].as_str().unwrap() {
        "A" => Some(Profile::A),
        "B" => Some(Profile::B),
        _ => None,
    }
}

#[test]
fn encryption_reproduces_every_value_of_c4() {
    let mut n = 0;
    for c in cases() {
        let Some(p) = profile(&c) else { continue };
        let eph = PrivateKey::new(h(&c, "eph_private").try_into().unwrap());
        let e = ecies::encrypt(p, &h(&c, "hn_public"), &eph, &h(&c, "scheme_input")).unwrap();
        let r = c["ref"].as_str().unwrap();
        assert_eq!(e.ephemeral_public, h(&c, "eph_public"), "{r} R");
        assert_eq!(
            e.derived.shared.expose().as_slice(),
            h(&c, "shared"),
            "{r} Z"
        );
        assert_eq!(
            e.derived.enc_key.expose().as_slice(),
            h(&c, "enc_key"),
            "{r} EK"
        );
        if c.get("icb").is_some() {
            assert_eq!(e.derived.icb.expose().as_slice(), h(&c, "icb"), "{r} ICB");
        }
        assert_eq!(
            e.derived.mac_key.expose().as_slice(),
            h(&c, "mac_key"),
            "{r} MK"
        );
        assert_eq!(e.ciphertext, h(&c, "ciphertext"), "{r} ciphertext");
        assert_eq!(e.mac.as_slice(), h(&c, "mac"), "{r} tag");
        assert_eq!(e.scheme_output(), h(&c, "scheme_output"), "{r} output");
        n += 1;
    }
    assert_eq!(n, 4);
}

#[test]
fn home_network_decrypts_and_derives_the_public_key() {
    for c in cases() {
        let Some(p) = profile(&c) else { continue };
        let hn = PrivateKey::new(h(&c, "hn_private").try_into().unwrap());
        assert_eq!(ecies::public_key(p, &hn).unwrap(), h(&c, "hn_public"));
        let (plain, d) = ecies::decrypt(p, &hn, &h(&c, "scheme_output")).unwrap();
        assert_eq!(plain.to_vec(), h(&c, "scheme_input"));
        assert_eq!(d.shared.expose().as_slice(), h(&c, "shared"));
        let eph = PrivateKey::new(h(&c, "eph_private").try_into().unwrap());
        assert_eq!(ecies::public_key(p, &eph).unwrap(), h(&c, "eph_public"));
    }
}

#[test]
fn profile_b_accepts_the_uncompressed_home_key_too() {
    let c = cases()
        .into_iter()
        .find(|c| c["ref"] == "TS 33.501 C.4.4.1")
        .unwrap();
    let eph = PrivateKey::new(h(&c, "eph_private").try_into().unwrap());
    let e = ecies::encrypt(
        Profile::B,
        &h(&c, "hn_public_uncompressed"),
        &eph,
        &h(&c, "scheme_input"),
    )
    .unwrap();
    assert_eq!(e.scheme_output(), h(&c, "scheme_output"));
}

#[test]
fn any_flipped_bit_is_rejected_by_the_mac_or_the_point_check() {
    let c = cases()
        .into_iter()
        .find(|c| c["ref"] == "TS 33.501 C.4.3.1")
        .unwrap();
    let hn = PrivateKey::new(h(&c, "hn_private").try_into().unwrap());
    let out = h(&c, "scheme_output");
    for byte in 0..out.len() {
        for bit in [0u8, 3, 7] {
            let mut bad = out.clone();
            bad[byte] ^= 1 << bit;
            assert!(
                ecies::decrypt(Profile::A, &hn, &bad).is_err(),
                "byte {byte} bit {bit} accepted"
            );
        }
    }
    // truncated below the fixed part
    assert!(matches!(
        ecies::decrypt(Profile::A, &hn, &out[..39]),
        Err(Error::Malformed(_))
    ));
}

#[test]
fn profile_b_rejects_off_curve_and_uncompressed_ephemeral_keys() {
    let c = cases()
        .into_iter()
        .find(|c| c["ref"] == "TS 33.501 C.4.4.1")
        .unwrap();
    let hn = PrivateKey::new(h(&c, "hn_private").try_into().unwrap());
    let mut out = h(&c, "scheme_output");
    out[0] = 0x04; // not a compressed point
    assert!(matches!(
        ecies::decrypt(Profile::B, &hn, &out),
        Err(Error::InvalidPublicKey(_))
    ));
    let mut out = h(&c, "scheme_output");
    out[1..33].fill(0xFF); // x >= p
    assert!(ecies::decrypt(Profile::B, &hn, &out).is_err());
}

#[test]
fn x25519_low_order_points_are_rejected() {
    let mut out = vec![0u8; 32]; // the zero point has order 4
    out.extend_from_slice(&[0; 5 + 8]);
    let hn = PrivateKey::new([7; 32]);
    assert!(matches!(
        ecies::decrypt(Profile::A, &hn, &out),
        Err(Error::InvalidPublicKey(_))
    ));
    let eph = PrivateKey::new([9; 32]);
    assert!(ecies::encrypt(Profile::A, &[0; 32], &eph, b"x").is_err());
}

#[test]
fn private_key_debug_is_redacted_and_zero_scalar_rejected() {
    let k = PrivateKey::new([0xAB; 32]);
    assert_eq!(format!("{k:?}"), "PrivateKey(****)");
    let zero = PrivateKey::new([0; 32]);
    assert!(matches!(
        ecies::public_key(Profile::B, &zero),
        Err(Error::InvalidPrivateKey)
    ));
}
