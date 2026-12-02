//! End-to-end tests of `onwai-sec cipher` and `onwai-sec mac` against the TS 33.401 Annex C data.

use std::process::{Command, Output};

use serde_json::Value;

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_onwai-sec"))
        .args(args)
        .output()
        .expect("run onwai-sec")
}

fn sets(name: &str) -> Vec<Value> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/ciphers.json");
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    doc[name].as_array().unwrap().clone()
}

fn s(v: &Value, n: &str) -> String {
    v[n].as_str().unwrap().to_string()
}

fn dir(v: &Value) -> &'static str {
    if v["direction"] == 0 { "ul" } else { "dl" }
}

#[test]
fn cipher_every_eea2_set_with_both_names() {
    for v in sets("eea2") {
        for alg in ["eea2", "nea2", "2", "128-NEA2"] {
            let o = run(&[
                "--json",
                "cipher",
                "--alg",
                alg,
                "--key",
                &s(&v, "key"),
                "--count",
                &format!("0x{}", s(&v, "count")),
                "--bearer",
                &v["bearer"].to_string(),
                "--dir",
                dir(&v),
                "--bits",
                &v["bits"].to_string(),
                "--data",
                &s(&v, "plaintext"),
            ]);
            assert!(
                o.status.success(),
                "{}: {}",
                v["id"],
                String::from_utf8_lossy(&o.stderr)
            );
            let j: Value = serde_json::from_slice(&o.stdout).unwrap();
            assert_eq!(j["output"], v["ciphertext"], "{} {alg}", v["id"]);
        }
    }
}

#[test]
fn mac_every_eia2_set_and_the_check_option() {
    for v in sets("eia2") {
        let count = u32::from_str_radix(&s(&v, "count"), 16)
            .unwrap()
            .to_string(); // decimal form
        let base = [
            "--json",
            "mac",
            "--alg",
            "nia2",
            "--key",
            &s(&v, "key"),
            "--count",
            &count,
            "--bearer",
            &v["bearer"].to_string(),
            "--dir",
            dir(&v),
            "--bits",
            &v["bits"].to_string(),
            "--data",
            &s(&v, "message"),
        ];
        let o = run(&base);
        assert!(o.status.success(), "{}", v["id"]);
        let j: Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(j["MAC"], v["mac"], "{}", v["id"]);

        let mac = s(&v, "mac");
        let mut good = base.to_vec();
        good.extend(["--expect", &mac]);
        let o = run(&good);
        assert!(o.status.success());
        assert_eq!(
            serde_json::from_slice::<Value>(&o.stdout).unwrap()["check"],
            "OK"
        );

        let mut bad = base.to_vec();
        bad.extend(["--expect", "00000000"]);
        let o = run(&bad);
        assert_eq!(o.status.code(), Some(1), "wrong MAC must fail");
        assert!(String::from_utf8_lossy(&o.stderr).contains("MAC mismatch"));
    }
}

#[test]
fn explain_shows_the_spec_layouts() {
    let v = &sets("eea2")[0];
    let o = run(&[
        "--explain",
        "cipher",
        "--alg",
        "eea2",
        "--key",
        &s(v, "key"),
        "--count",
        "0x398a59b4",
        "--bearer",
        "21",
        "--dir",
        "dl",
        "--bits",
        "253",
        "--data",
        &s(v, "plaintext"),
    ]);
    let t = String::from_utf8_lossy(&o.stdout);
    // C.1.1: counter block T1 = 398a59b4 ac000000 00000000 00000000, keystream block 1 = 71e57e24 710ea81e 6398b52b da5f3f94
    assert!(t.contains("398a59b4ac0000000000000000000000"), "{t}");
    assert!(t.contains("71e57e24710ea81e6398b52bda5f3f94"), "{t}");

    let v = &sets("eia2")[0];
    let o = run(&[
        "--explain",
        "mac",
        "--alg",
        "eia2",
        "--key",
        &s(v, "key"),
        "--count",
        "0x38a6f056",
        "--bearer",
        "24",
        "--dir",
        "ul",
        "--bits",
        "58",
        "--data",
        &s(v, "message"),
    ]);
    let t = String::from_utf8_lossy(&o.stdout);
    // C.2.1: Mlen = 122, M = 38a6f056 c0000000 33323462 63393840
    assert!(t.contains("38a6f056c00000003332346263393840"), "{t}");
    assert!(t.contains("122 bits"), "{t}");
}

#[test]
fn null_algorithm_does_nothing() {
    let o = run(&[
        "cipher",
        "--alg",
        "nea0",
        "--key",
        "00000000000000000000000000000000",
        "--count",
        "1",
        "--bearer",
        "1",
        "--dir",
        "ul",
        "--data",
        "aabbcc",
    ]);
    assert!(o.status.success());
    assert!(String::from_utf8_lossy(&o.stdout).contains("aabbcc"));
}

fn sage(name: &str) -> Vec<Value> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/sage.json");
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    doc[name].as_array().unwrap().clone()
}

#[test]
fn cipher_and_mac_with_snow3g_and_zuc_follow_the_sage_test_data() {
    for (set, alg) in [("uea2", "eea1"), ("eea3", "nea3")] {
        for v in sage(set) {
            let o = run(&[
                "--json",
                "cipher",
                "--alg",
                alg,
                "--key",
                &s(&v, "key"),
                "--count",
                &format!("0x{}", s(&v, "count")),
                "--bearer",
                &v["bearer"].to_string(),
                "--dir",
                dir(&v),
                "--bits",
                &v["bits"].to_string(),
                "--data",
                &s(&v, "plaintext"),
            ]);
            assert!(
                o.status.success(),
                "{}: {}",
                v["id"],
                String::from_utf8_lossy(&o.stderr)
            );
            let j: Value = serde_json::from_slice(&o.stdout).unwrap();
            assert_eq!(j["output"], v["ciphertext"], "{} {alg}", v["id"]);
        }
    }
    // MAC: 128-EIA3 from the SAGE data and 128-EIA1 from TS 33.401 C.4 (FRESH = BEARER || 0^27)
    let mut cases: Vec<(&str, Value)> = sage("eia3").into_iter().map(|v| ("nia3", v)).collect();
    cases.extend(sets("eia1").into_iter().map(|v| ("eia1", v)));
    assert_eq!(cases.len(), 12);
    for (alg, v) in cases {
        let o = run(&[
            "--json",
            "mac",
            "--alg",
            alg,
            "--key",
            &s(&v, "key"),
            "--count",
            &format!("0x{}", s(&v, "count")),
            "--bearer",
            &v["bearer"].to_string(),
            "--dir",
            dir(&v),
            "--bits",
            &v["bits"].to_string(),
            "--data",
            &s(&v, "message"),
        ]);
        assert!(
            o.status.success(),
            "{}: {}",
            v["id"],
            String::from_utf8_lossy(&o.stderr)
        );
        let j: Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(j["MAC"], v["mac"], "{} {alg}", v["id"]);
    }
}

#[test]
fn input_errors_exit_1() {
    let key = "2bd6459f82c5b300952c49104881ff48";
    for args in [
        vec![
            "cipher", "--alg", "nea9", "--key", key, "--count", "1", "--bearer", "1", "--dir",
            "ul", "--data", "00",
        ],
        vec![
            "cipher",
            "--alg",
            "nea2",
            "--key",
            key,
            "--count",
            "0x1ffffffff",
            "--bearer",
            "1",
            "--dir",
            "ul",
            "--data",
            "00",
        ],
        vec![
            "cipher", "--alg", "nea2", "--key", key, "--count", "1", "--bearer", "32", "--dir",
            "ul", "--data", "00",
        ],
        vec![
            "cipher", "--alg", "nea2", "--key", key, "--count", "1", "--bearer", "1", "--dir",
            "ul", "--bits", "17", "--data", "0000",
        ],
        vec![
            "mac", "--alg", "nia2", "--key", "00", "--count", "1", "--bearer", "1", "--dir", "ul",
            "--data", "00",
        ],
    ] {
        let o = run(&args);
        assert_eq!(
            o.status.code(),
            Some(1),
            "{args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
}

#[test]
fn explain_shows_the_snow3g_and_zuc_initialisation() {
    // UEA2 test set 3 (SAGE Document 3 4.5): IV0 = IV2 = 1c000000 (BEARER 3, DIRECTION 1), IV1 = IV3 = COUNT
    let v = &sage("uea2")[2];
    let o = run(&[
        "--explain",
        "cipher",
        "--alg",
        "eea1",
        "--key",
        &s(v, "key"),
        "--count",
        &format!("0x{}", s(v, "count")),
        "--bearer",
        &v["bearer"].to_string(),
        "--dir",
        dir(v),
        "--bits",
        &v["bits"].to_string(),
        "--data",
        &s(v, "plaintext"),
    ]);
    let t = String::from_utf8_lossy(&o.stdout);
    assert!(t.contains("1c000000 fa556b26 1c000000 fa556b26"), "{t}");
    assert!(t.contains("1010d852 4ea5f145 4c0d5120 5acb1d64"), "{t}");
    assert!(t.contains(&s(v, "keystream")), "{t}");
    // UIA2 as 128-EIA1: FRESH = BEARER || 0^27, so BEARER 31 gives f8000000 (TS 33.401 C.4.1)
    let v = &sets("eia1")[0];
    let o = run(&[
        "--explain",
        "mac",
        "--alg",
        "nia1",
        "--key",
        &s(v, "key"),
        "--count",
        &format!("0x{}", s(v, "count")),
        "--bearer",
        &v["bearer"].to_string(),
        "--dir",
        dir(v),
        "--bits",
        &v["bits"].to_string(),
        "--data",
        &s(v, "message"),
    ]);
    let t = String::from_utf8_lossy(&o.stdout);
    assert!(t.contains("f8000000 38a6f056 f8000000 38a6f056"), "{t}");
    assert!(t.contains("z5 (OTP)"), "{t}");
    // 128-EIA3 (direction 1, SAGE 5.4): the direction bit is XORed into IV[8] and IV[14]
    let v = &sage("eia3")[2];
    let o = run(&[
        "--explain",
        "mac",
        "--alg",
        "eia3",
        "--key",
        &s(v, "key"),
        "--count",
        &format!("0x{}", s(v, "count")),
        "--bearer",
        &v["bearer"].to_string(),
        "--dir",
        dir(v),
        "--bits",
        &v["bits"].to_string(),
        "--data",
        &s(v, "message"),
    ]);
    let t = String::from_utf8_lossy(&o.stdout);
    assert!(t.contains("a94059da50000000294059da50008000"), "{t}");
}
