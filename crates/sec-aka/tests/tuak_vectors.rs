//! `Keccak-f[1600]` and TUAK against the test data of TS 35.233 (`vectors/tuak.json`, copied by `tools/extract_tuak_vectors.py`).

use sec_aka::{
    AkaAlgorithm,
    keccak::{STATE_BYTES, keccak_f1600},
    tuak::{Top, Tuak, TuakConfig, derive_topc},
};
use sec_core::{Rand, hex};
use serde_json::Value;

fn doc() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/tuak.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn h(c: &Value, n: &str) -> Vec<u8> {
    hex::decode(c[n].as_str().unwrap_or_else(|| panic!("field {n}"))).unwrap()
}

#[test]
fn keccak_f1600_test_sets() {
    let d = doc();
    let sets = d["keccak"].as_array().unwrap();
    assert_eq!(sets.len(), 6);
    for c in sets {
        let mut st: [u8; STATE_BYTES] = h(c, "in").try_into().unwrap();
        keccak_f1600(&mut st, 1);
        assert_eq!(st.as_slice(), h(c, "out").as_slice(), "{}", c["name"]);
    }
}

fn config(c: &Value) -> TuakConfig {
    let bits = |n: &str| c[n].as_u64().unwrap() as usize / 8;
    TuakConfig {
        k_len: bits("k_bits"),
        mac_len: bits("mac_bits"),
        res_len: bits("res_bits"),
        ck_len: bits("ck_bits"),
        ik_len: bits("ik_bits"),
        iterations: c["iterations"].as_u64().unwrap() as u32,
    }
}

#[test]
fn tuak_test_sets() {
    let d = doc();
    let sets = d["tuak"].as_array().unwrap();
    assert_eq!(sets.len(), 6);
    for c in sets {
        let name = c["name"].as_str().unwrap();
        let cfg = config(c);
        let k = h(c, "k");
        let top = Top::new(h(c, "top").try_into().unwrap());
        let rand = Rand(h(c, "rand").try_into().unwrap());
        let sqn: [u8; 6] = h(c, "sqn").try_into().unwrap();
        let amf: [u8; 2] = h(c, "amf").try_into().unwrap();

        let topc = derive_topc(&k, &top, cfg.iterations).unwrap();
        assert_eq!(
            topc.expose().as_slice(),
            h(c, "topc").as_slice(),
            "TOPc of {name}"
        );

        for t in [
            Tuak::from_top(&k, &top, cfg).unwrap(),
            Tuak::new(&k, &topc, cfg).unwrap(),
        ] {
            assert_eq!(t.f1(&rand, &sqn, &amf), h(c, "f1"), "f1 of {name}");
            assert_eq!(
                t.f1_star(&rand, &sqn, &amf),
                h(c, "f1_star"),
                "f1* of {name}"
            );
            let o = t.f2345(&rand);
            assert_eq!(o.res.as_slice(), h(c, "f2").as_slice(), "f2 of {name}");
            assert_eq!(o.ck.as_slice(), h(c, "f3").as_slice(), "f3 of {name}");
            assert_eq!(o.ik.as_slice(), h(c, "f4").as_slice(), "f4 of {name}");
            assert_eq!(o.ak.as_slice(), h(c, "f5").as_slice(), "f5 of {name}");
            assert_eq!(
                t.f5_star(&rand).as_slice(),
                h(c, "f5_star").as_slice(),
                "f5* of {name}"
            );
        }
    }
}

#[test]
fn only_3gpp_sizes_become_an_aka_algorithm() {
    let d = doc();
    let sets = d["tuak"].as_array().unwrap();
    // set 1 (K 128, MAC 64, RES 32, CK/IK 128) is allowed; set 5 (K 256, CK 256, RES 256) is not
    let ok = &sets[0];
    let cfg = config(ok);
    let t = Tuak::from_top(
        &h(ok, "k"),
        &Top::new(h(ok, "top").try_into().unwrap()),
        cfg,
    )
    .unwrap();
    let aka = t.into_aka().unwrap();
    let rand = Rand(h(ok, "rand").try_into().unwrap());
    let sqn: [u8; 6] = h(ok, "sqn").try_into().unwrap();
    let amf: [u8; 2] = h(ok, "amf").try_into().unwrap();
    assert_eq!(aka.f1(&rand, &sqn, &amf).as_slice(), h(ok, "f1").as_slice());
    let f = aka.f2345(&rand);
    assert_eq!(f.res.as_bytes(), h(ok, "f2").as_slice());
    assert_eq!(f.ck.expose().as_slice(), h(ok, "f3").as_slice());

    let bad = &sets[4];
    let t = Tuak::from_top(
        &h(bad, "k"),
        &Top::new(h(bad, "top").try_into().unwrap()),
        config(bad),
    )
    .unwrap();
    assert!(t.into_aka().is_err());
}

#[test]
fn configuration_errors_and_redaction() {
    let top = Top::new([1; 32]);
    assert!(Tuak::from_top(&[0; 15], &top, TuakConfig::AKA).is_err());
    assert!(
        Tuak::from_top(
            &[0; 16],
            &top,
            TuakConfig {
                res_len: 5,
                ..TuakConfig::AKA
            }
        )
        .is_err()
    );
    assert!(
        Tuak::from_top(
            &[0; 16],
            &top,
            TuakConfig {
                iterations: 0,
                ..TuakConfig::AKA
            }
        )
        .is_err()
    );
    assert!(
        Tuak::from_top(&[0; 32], &top, TuakConfig::AKA).is_err(),
        "K length must match the configuration"
    );
    let t = Tuak::from_top(&[0; 16], &top, TuakConfig::AKA).unwrap();
    assert!(format!("{t:?}").ends_with("****)"));
    assert_eq!(format!("{:?}", t.f2345(&Rand([0; 16]))), "TuakF2345(****)");
    // different iteration counts give different results
    let t2 = Tuak::from_top(
        &[0; 16],
        &top,
        TuakConfig {
            iterations: 2,
            ..TuakConfig::AKA
        },
    )
    .unwrap();
    assert_ne!(t.topc(), t2.topc());
}
