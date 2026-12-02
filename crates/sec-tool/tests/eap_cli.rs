//! End-to-end tests of `onwai-sec eap …` against the RFC 5448 Appendix C data (vectors/eap_aka_prime_rfc.json) and the
//! independent oracle (vectors/eap_aka_prime.json).

use std::process::{Command, Output};

use serde_json::Value;

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_onwai-sec"))
        .args(args)
        .output()
        .expect("run onwai-sec")
}

fn json(args: &[&str]) -> Value {
    let mut a = vec!["--json"];
    a.extend_from_slice(args);
    let o = run(&a);
    assert!(
        o.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    serde_json::from_slice(&o.stdout).unwrap()
}

fn load(file: &str) -> Vec<Value> {
    let path = format!("{}/../../vectors/{file}", env!("CARGO_MANIFEST_DIR"));
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    doc["cases"].as_array().unwrap().clone()
}

fn st(c: &Value, n: &str) -> String {
    c[n].as_str().unwrap().to_owned()
}

#[test]
fn keys_match_every_rfc_5448_case() {
    for c in load("eap_aka_prime_rfc.json") {
        let v = json(&[
            "eap",
            "keys",
            "--ck",
            &st(&c, "ck"),
            "--ik",
            &st(&c, "ik"),
            "--autn",
            &st(&c, "autn"),
            "--network-name",
            &st(&c, "network_name"),
            "--identity",
            &st(&c, "identity"),
        ]);
        for (field, name) in [
            ("CK'", "ck_prime"),
            ("IK'", "ik_prime"),
            ("K_encr", "k_encr"),
            ("K_aut", "k_aut"),
            ("K_re", "k_re"),
            ("MSK", "msk"),
            ("EMSK", "emsk"),
        ] {
            assert_eq!(v[field], c[name], "{} {field}", c["id"]);
        }
    }
}

#[test]
fn run_reproduces_rfc_5448_cases_1_and_2() {
    let cases = load("eap_aka_prime_rfc.json");
    for (c, nn) in [(&cases[0], "WLAN"), (&cases[1], "HRPD")] {
        let v = json(&[
            "eap",
            "run",
            "--k",
            "5122250214c33e723a5dd523fc145fc0",
            "--opc",
            "981d464c7c52eb6e5036234984ad0bcf",
            "--rand",
            "81e92b6c0ee0e12ebceba8d92a99dfa5",
            "--sqn",
            "16f3b3f70fc2",
            "--amf",
            "c3ab",
            "--network-name",
            nn,
            "--identity",
            "0555444333222111",
        ]);
        assert_eq!(v["key agreement (server = peer)"], "OK");
        assert_eq!(v["MSK"], c["msk"]);
        assert_eq!(v["EMSK"], c["emsk"]);
        assert_eq!(v["CK'"], c["ck_prime"]);
    }
}

#[test]
fn run_5g_gives_kausf_and_kseaf_of_the_oracle_formulas() {
    let v = json(&[
        "eap",
        "run",
        "--k",
        "465b5ce8b199b49faa5f0a2ee238a6bc",
        "--opc",
        "cd63cb71954a9f4e48a5994e37a02baf",
        "--rand",
        "23553cbe9637a89d218ae64dae47bf35",
        "--sqn",
        "000000000020",
        "--plmn",
        "00101",
        "--supi",
        "001010000000001",
    ]);
    assert_eq!(v["network name"], "5G:mnc001.mcc001.3gppnetwork.org");
    assert_eq!(v["identity (key derivation)"], "001010000000001");
    let emsk = v["EMSK"].as_str().unwrap();
    assert_eq!(v["KAUSF (EMSK[0..256])"].as_str().unwrap(), &emsk[..64]);
    // the same values through the separate commands
    let k = json(&["eap", "kausf", "--emsk", emsk, "--plmn", "00101"]);
    assert_eq!(k["KAUSF"], v["KAUSF (EMSK[0..256])"]);
    assert_eq!(k["KSEAF (A.6)"], v["KSEAF (A.6)"]);
}

#[test]
fn decode_checks_at_mac_of_the_oracle_packets() {
    for c in load("eap_aka_prime.json") {
        for field in ["request", "response"] {
            let ok = run(&[
                "eap",
                "decode",
                "--packet",
                &st(&c, field),
                "--k-aut",
                &st(&c, "k_aut"),
            ]);
            assert!(ok.status.success(), "{} {field}", c["name"]);
            // a different key must fail with exit code 1
            let bad = run(&[
                "eap",
                "decode",
                "--packet",
                &st(&c, field),
                "--k-aut",
                &"00".repeat(32),
            ]);
            assert_eq!(bad.status.code(), Some(1), "{} {field}", c["name"]);
        }
    }
}

#[test]
fn wlcp_and_emergency_keys_match_the_oracle() {
    for c in load("eap_aka_prime.json") {
        if c["generation"] != "4g" {
            continue;
        }
        let v = json(&["eap", "wlcp-key", "--emsk", &st(&c, "emsk")]);
        assert_eq!(v["WLCP key"], c["wlcp_key"]);
        let v = json(&[
            "eap",
            "emergency-msk",
            "--imei-hex",
            &st(&c, "emergency_imei"),
        ]);
        assert_eq!(v["MSK"], c["emergency_msk"]);
    }
}

#[test]
fn input_errors_exit_with_code_1() {
    // both network name forms
    let o = run(&[
        "eap",
        "keys",
        "--ck",
        &"00".repeat(16),
        "--ik",
        &"00".repeat(16),
        "--sqn-xor-ak",
        "000000000000",
        "--network-name",
        "WLAN",
        "--plmn",
        "00101",
        "--identity",
        "x",
    ]);
    assert_eq!(o.status.code(), Some(1));
    // 5G needs the SUPI
    let o = run(&[
        "eap",
        "keys",
        "--ck",
        &"00".repeat(16),
        "--ik",
        &"00".repeat(16),
        "--sqn-xor-ak",
        "000000000000",
        "--plmn",
        "00101",
        "--identity",
        "x",
    ]);
    assert_eq!(o.status.code(), Some(1));
    // short EMSK
    let o = run(&["eap", "kausf", "--emsk", "00"]);
    assert_eq!(o.status.code(), Some(1));
}

#[test]
fn explain_shows_the_kdf_string_and_the_prf_seed() {
    let o = run(&[
        "--explain",
        "eap",
        "keys",
        "--ck",
        "5349fbe098649f948f5d2e973a81c00f",
        "--ik",
        "9744871ad32bf9bbd1dd5ce54e3e2e5a",
        "--sqn-xor-ak",
        "bb52e91c747a",
        "--network-name",
        "WLAN",
        "--identity",
        "0555444333222111",
    ]);
    let text = String::from_utf8_lossy(&o.stdout);
    // S = FC 0x20 | "WLAN" | 0004 | SQN^AK | 0006
    assert!(text.contains("20574c414e0004bb52e91c747a0006"), "{text}");
    // PRF' seed = "EAP-AKA'" | identity
    assert!(
        text.contains("4541502d414b412730353535343434333333323232313131"),
        "{text}"
    );
}
