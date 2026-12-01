//! End-to-end tests of `onwai-sec tuak` and `onwai-sec aka …` against the TS 35.233 / TS 35.208 vectors.

use std::process::{Command, Output};

use serde_json::Value;

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_onwai-sec"))
        .args(args)
        .output()
        .expect("run onwai-sec")
}

fn load(file: &str) -> Value {
    let path = format!("{}/../../vectors/{file}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn json(args: &[&str]) -> Value {
    let o = run(args);
    assert!(
        o.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    serde_json::from_slice(&o.stdout).unwrap()
}

fn s(c: &Value, n: &str) -> String {
    c[n].as_str().unwrap().to_string()
}

#[test]
fn tuak_vectors_through_the_binary() {
    for c in load("tuak.json")["tuak"].as_array().unwrap() {
        let bits = |n: &str| c[n].as_u64().unwrap().to_string();
        let v = json(&[
            "--json",
            "tuak",
            "--k",
            &s(c, "k"),
            "--top",
            &s(c, "top"),
            "--rand",
            &s(c, "rand"),
            "--sqn",
            &s(c, "sqn"),
            "--amf",
            &s(c, "amf"),
            "--mac-bits",
            &bits("mac_bits"),
            "--res-bits",
            &bits("res_bits"),
            "--ck-bits",
            &bits("ck_bits"),
            "--ik-bits",
            &bits("ik_bits"),
            "--iterations",
            &bits("iterations"),
        ]);
        assert_eq!(v["TOPc"], c["topc"], "{}", c["name"]);
        assert_eq!(v["f1  MAC-A"], c["f1"]);
        assert_eq!(v["f1* MAC-S"], c["f1_star"]);
        assert_eq!(v["f2  RES"], c["f2"]);
        assert_eq!(v["f3  CK"], c["f3"]);
        assert_eq!(v["f4  IK"], c["f4"]);
        assert_eq!(v["f5  AK"], c["f5"]);
        assert_eq!(v["f5* AK"], c["f5_star"]);
    }
}

#[test]
fn aka_chain_with_milenage_set_1() {
    let c = &load("milenage.json")["cases"][0];
    let alg = [
        "--alg",
        "milenage",
        "--k",
        &s(c, "k"),
        "--opc",
        &s(c, "opc"),
    ];
    let (rand, sqn, amf) = (s(c, "rand"), s(c, "sqn"), s(c, "amf"));

    let mut a = vec!["--json", "aka", "vector"];
    a.extend(alg);
    a.extend(["--rand", &rand, "--sqn", &sqn, "--amf", &amf]);
    let v = json(&a);
    assert_eq!(v["XRES"], c["f2"]);
    assert_eq!(v["CK"], c["f3"]);
    assert_eq!(v["MAC-A"], c["f1"]);
    let autn = v["AUTN"].as_str().unwrap().to_string();
    // AUTN = (SQN ^ f5) || AMF || f1; set 1: ff9bb4d0b607 ^ aa689c648370 = 55f328b43577
    assert_eq!(autn, format!("55f328b43577{amf}{}", s(c, "f1")));

    let mut a = vec!["--json", "aka", "autn"];
    a.extend(alg);
    a.extend(["--rand", &rand, "--autn", &autn]);
    let v = json(&a);
    assert_eq!(v["SQN"], c["sqn"]);
    assert_eq!(v["MAC verifies"], "true");
    assert_eq!(v["RES"], c["f2"]);

    // a flipped bit in the MAC: exit 1
    let bad = format!(
        "{}{}",
        &autn[..31],
        if autn.ends_with('0') { '1' } else { '0' }
    );
    let mut a = vec!["aka", "autn"];
    a.extend(alg);
    a.extend(["--rand", &rand, "--autn", &bad]);
    let o = run(&a);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("MAC failure"));

    // AUTS and re-synchronisation round trip
    let mut a = vec!["--json", "aka", "auts"];
    a.extend(alg);
    a.extend(["--rand", &rand, "--sqn-ms", &sqn]);
    let v = json(&a);
    // Conc(SQNMS) = SQNMS ^ f5*: ff9bb4d0b607 ^ 451e8beca43b
    assert_eq!(v["Conc(SQNMS)"], "ba853f3c123c");
    let auts = v["AUTS"].as_str().unwrap().to_string();
    let mut a = vec!["--json", "aka", "resync"];
    a.extend(alg);
    a.extend(["--rand", &rand, "--auts", &auts]);
    assert_eq!(json(&a)["SQNMS"], c["sqn"]);
}

#[test]
fn aka_with_tuak_and_argument_errors() {
    let c = &load("tuak.json")["tuak"][0]; // K 128, MAC 64, RES 32, CK/IK 128: usable in 3GPP
    let v = json(&[
        "--json",
        "aka",
        "vector",
        "--alg",
        "tuak",
        "--k",
        &s(c, "k"),
        "--top",
        &s(c, "top"),
        "--res-bits",
        "32",
        "--rand",
        &s(c, "rand"),
        "--sqn",
        &s(c, "sqn"),
        "--amf",
        &s(c, "amf"),
    ]);
    assert_eq!(v["XRES"], c["f2"]);
    assert_eq!(v["MAC-A"], c["f1"]);
    // wrong combinations are input errors (exit 1), not panics
    for args in [
        vec![
            "aka", "vector", "--alg", "milenage", "--k", "00", "--op", "00", "--rand", "00",
            "--sqn", "00", "--amf", "00",
        ],
        vec![
            "aka",
            "vector",
            "--alg",
            "tuak",
            "--k",
            &s(c, "k"),
            "--opc",
            "00",
            "--rand",
            &s(c, "rand"),
            "--sqn",
            &s(c, "sqn"),
        ],
        vec![
            "aka",
            "vector",
            "--alg",
            "tuak",
            "--k",
            &s(c, "k"),
            "--top",
            &s(c, "top"),
            "--res-bits",
            "256",
            "--rand",
            &s(c, "rand"),
            "--sqn",
            &s(c, "sqn"),
        ],
    ] {
        let code = run(&args).status.code();
        assert!(matches!(code, Some(1) | Some(2)), "{args:?} -> {code:?}");
    }
}
