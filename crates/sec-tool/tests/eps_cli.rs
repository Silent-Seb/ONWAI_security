//! End-to-end tests of `onwai-sec eps …` and `onwai-sec chain` against vectors/eps.json (independent Python oracle).

use std::process::{Command, Output};

use serde_json::Value;

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_onwai-sec"))
        .args(args)
        .output()
        .expect("run onwai-sec")
}

fn cases() -> Vec<Value> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/eps.json");
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    doc["cases"].as_array().unwrap().clone()
}

fn json(args: &[&str]) -> Value {
    let mut a = vec!["--json", "--explain"];
    a.extend_from_slice(args);
    let o = run(&a);
    assert!(
        o.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    serde_json::from_slice(&o.stdout).unwrap()
}

fn s(c: &Value, n: &str) -> String {
    match &c["in"][n] {
        Value::String(x) => x.clone(),
        v => v.to_string(),
    }
}

#[test]
fn every_oracle_case_through_the_binary() {
    for c in cases() {
        let name = c["name"].as_str().unwrap();
        let out = c["out"].as_str().unwrap();
        let want_s = c["s"].as_str().unwrap();
        let (v, field): (Value, &str) = match c["fn"].as_str().unwrap() {
            "kasme" => (
                json(&[
                    "eps",
                    "kasme",
                    "--ck",
                    &s(&c, "ck"),
                    "--ik",
                    &s(&c, "ik"),
                    "--plmn",
                    &s(&c, "plmn"),
                    "--sqn-xor-ak",
                    &s(&c, "sqn_xor_ak"),
                ]),
                "KASME",
            ),
            "kenb" => (
                json(&[
                    "eps",
                    "kenb",
                    "--kasme",
                    &s(&c, "kasme"),
                    "--ul-count",
                    &s(&c, "count"),
                ]),
                "KeNB",
            ),
            "nh" => (
                json(&[
                    "eps",
                    "nh",
                    "--kasme",
                    &s(&c, "kasme"),
                    "--sync",
                    &s(&c, "sync"),
                ]),
                "NH",
            ),
            "kenb_star" => (
                json(&[
                    "eps",
                    "kenb-star",
                    "--key",
                    &s(&c, "base"),
                    "--pci",
                    &s(&c, "pci"),
                    "--earfcn",
                    &s(&c, "earfcn"),
                ]),
                "KeNB*",
            ),
            "alg_key" => {
                let ty = [
                    "nas-enc", "nas-int", "rrc-enc", "rrc-int", "up-enc", "up-int",
                ][c["in"]["type"].as_u64().unwrap() as usize - 1];
                (
                    json(&[
                        "eps",
                        "alg-key",
                        "--key",
                        &s(&c, "parent"),
                        "--type",
                        ty,
                        "--alg",
                        &s(&c, "alg"),
                    ]),
                    "key",
                )
            }
            f @ ("ck_ik_handover" | "ck_ik_srvcc" | "ck_ik_idle") => {
                let kind = match f {
                    "ck_ik_handover" => "handover",
                    "ck_ik_srvcc" => "srvcc",
                    _ => "idle",
                };
                let v = json(&[
                    "eps",
                    "ck-ik",
                    "--kind",
                    kind,
                    "--kasme",
                    &s(&c, "kasme"),
                    "--count",
                    &s(&c, "count"),
                ]);
                assert_eq!(
                    format!("{}{}", v["CK"].as_str().unwrap(), v["IK"].as_str().unwrap()),
                    out,
                    "{name}"
                );
                assert_eq!(v["S"], want_s, "S of {name}");
                continue;
            }
            "nas_token" => (
                json(&[
                    "eps",
                    "nas-token",
                    "--kasme",
                    &s(&c, "kasme"),
                    "--ul-count",
                    &s(&c, "count"),
                ]),
                "NAS-token",
            ),
            "kasme_mapped_handover" => (
                json(&[
                    "eps",
                    "kasme-mapped",
                    "--ck",
                    &s(&c, "ck"),
                    "--ik",
                    &s(&c, "ik"),
                    "--nonce-mme",
                    &s(&c, "nonce_mme"),
                ]),
                "K'ASME",
            ),
            "kasme_mapped_idle" => (
                json(&[
                    "eps",
                    "kasme-mapped",
                    "--ck",
                    &s(&c, "ck"),
                    "--ik",
                    &s(&c, "ik"),
                    "--nonce-mme",
                    &s(&c, "nonce_mme"),
                    "--nonce-ue",
                    &s(&c, "nonce_ue"),
                ]),
                "K'ASME",
            ),
            f @ ("s_kenb" | "lwip_psk" | "s_kwt") => {
                let (kind, field) = match f {
                    "s_kenb" => ("s-kenb", "S-KeNB"),
                    "lwip_psk" => ("lwip-psk", "LWIP-PSK"),
                    _ => ("s-kwt", "S-KWT"),
                };
                (
                    json(&[
                        "eps",
                        "secondary-key",
                        "--kind",
                        kind,
                        "--kenb",
                        &s(&c, "kenb"),
                        "--counter",
                        &s(&c, "counter"),
                    ]),
                    field,
                )
            }
            "iops_kn" => (
                json(&[
                    "eps",
                    "iops-kn",
                    "--mk",
                    &s(&c, "mk"),
                    "--fn-n",
                    &s(&c, "f_n"),
                    "--imsi",
                    &s(&c, "imsi"),
                ]),
                "K_n",
            ),
            f => panic!("unknown {f}"),
        };
        assert_eq!(v[field], out, "{name}");
        assert_eq!(v["S"], want_s, "S of {name}");
    }
}

#[test]
fn nas_and_as_key_helpers_match_the_single_alg_key_command() {
    let kasme = "42".repeat(32);
    let v = json(&[
        "eps", "nas-keys", "--kasme", &kasme, "--enc", "eea2", "--int", "eia1",
    ]);
    let enc = json(&[
        "eps", "alg-key", "--key", &kasme, "--type", "nas-enc", "--alg", "2",
    ]);
    let int = json(&[
        "eps", "alg-key", "--key", &kasme, "--type", "nas-int", "--alg", "1",
    ]);
    assert_eq!(v["KNASenc"], enc["key"]);
    assert_eq!(v["KNASint"], int["key"]);
    let kenb = "09".repeat(32);
    let v = json(&[
        "eps", "as-keys", "--kenb", &kenb, "--enc", "2", "--int", "2",
    ]);
    for (field, ty) in [
        ("KRRCenc", "rrc-enc"),
        ("KRRCint", "rrc-int"),
        ("KUPenc", "up-enc"),
        ("KUPint", "up-int"),
    ] {
        let one = json(&["eps", "alg-key", "--key", &kenb, "--type", ty, "--alg", "2"]);
        assert_eq!(v[field], one["key"], "{field}");
    }
}

#[test]
fn chain_matches_the_oracle_kasme_for_milenage_test_set_2() {
    let c = &cases()[0];
    assert!(c["name"].as_str().unwrap().contains("test set 2"));
    let v = json(&[
        "chain",
        "--gen",
        "4g",
        "--k",
        "465b5ce8b199b49faa5f0a2ee238a6bc",
        "--opc",
        "cd63cb71954a9f4e48a5994e37a02baf",
        "--rand",
        "23553cbe9637a89d218ae64dae47bf35",
        "--sqn",
        "ff9bb4d0b607",
        "--plmn",
        "00101",
    ]);
    assert_eq!(v["KASME (HSS/MME)"], c["out"]);
    assert_eq!(v["KASME (UE)"], c["out"]);
    assert_eq!(v["KASME check"], "OK");
    assert_eq!(v["RES check"], "OK");
    assert_eq!(v["XRES"], "a54211d5e3ba50bf", "f2 of TS 35.208 test set 2");
    // the AMF given is forced to carry the separation bit
    assert_eq!(v["AMF (separation bit set)"], "8000");
    // a different serving network gives different keys
    let w = json(&[
        "chain",
        "--gen",
        "4g",
        "--k",
        "465b5ce8b199b49faa5f0a2ee238a6bc",
        "--opc",
        "cd63cb71954a9f4e48a5994e37a02baf",
        "--rand",
        "23553cbe9637a89d218ae64dae47bf35",
        "--sqn",
        "ff9bb4d0b607",
        "--plmn",
        "310260",
    ]);
    assert_ne!(v["KASME (HSS/MME)"], w["KASME (HSS/MME)"]);
}

#[test]
fn chain_works_with_tuak_and_op() {
    let o = run(&[
        "--json",
        "chain",
        "--gen",
        "4g",
        "--alg",
        "tuak",
        "--k",
        "abababababababababababababababab",
        "--top",
        "55c5acc4fc2b80cc50a1b58b3f7d3e2c0d1c6a6e8f9aa4b3a2d1c0ffee123456",
        "--rand",
        "42424242424242424242424242424242",
        "--sqn",
        "000000000020",
        "--plmn",
        "262021",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["KASME check"], "OK");
    let o = run(&[
        "--json",
        "chain",
        "--gen",
        "4g",
        "--k",
        "465b5ce8b199b49faa5f0a2ee238a6bc",
        "--op",
        "cdc202d5123e20f62b6d676ac72cb318",
        "--rand",
        "23553cbe9637a89d218ae64dae47bf35",
        "--sqn",
        "ff9bb4d0b607",
        "--plmn",
        "00101",
    ]);
    let w: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(
        w["KASME (HSS/MME)"],
        cases()[0]["out"],
        "OP and OPc give the same chain"
    );
}

#[test]
fn input_errors_exit_1() {
    let kasme = "42".repeat(32);
    for args in [
        vec![
            "eps",
            "kasme",
            "--ck",
            "00",
            "--ik",
            "00",
            "--plmn",
            "00101",
            "--sqn-xor-ak",
            "000000000000",
        ],
        vec!["eps", "kenb", "--kasme", &kasme, "--ul-count", "4294967296"],
        vec![
            "eps",
            "kenb-star",
            "--key",
            &kasme,
            "--pci",
            "1",
            "--earfcn",
            "262144",
        ],
        vec![
            "eps", "alg-key", "--key", &kasme, "--type", "nas-enc", "--alg", "16",
        ],
        vec![
            "eps", "nas-keys", "--kasme", &kasme, "--enc", "eea9", "--int", "eia2",
        ],
        vec![
            "eps",
            "kasme",
            "--ck",
            &"00".repeat(16),
            "--ik",
            &"00".repeat(16),
            "--plmn",
            "0010",
            "--sqn-xor-ak",
            "000000000000",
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
