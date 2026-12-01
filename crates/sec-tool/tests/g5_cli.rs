//! End-to-end tests of `onwai-sec 5g …` against vectors/5gs.json (independent Python oracle).

use std::process::{Command, Output};

use serde_json::Value;

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_onwai-sec"))
        .args(args)
        .output()
        .expect("run onwai-sec")
}

fn cases() -> Vec<Value> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/5gs.json");
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    doc["cases"].as_array().unwrap().clone()
}

fn json(args: &[&str]) -> Value {
    let mut a = vec!["--json", "--explain", "5g"];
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
        let g = |n: &str| s(&c, n);
        let (v, field): (Value, &str) = match c["fn"].as_str().unwrap() {
            "kausf" => (
                json(&[
                    "kausf",
                    "--ck",
                    &g("ck"),
                    "--ik",
                    &g("ik"),
                    "--snn",
                    &g("snn"),
                    "--sqn-xor-ak",
                    &g("sqn_xor_ak"),
                ]),
                "KAUSF",
            ),
            "ck_ik_prime" => {
                let v = json(&[
                    "ck-ik-prime",
                    "--ck",
                    &g("ck"),
                    "--ik",
                    &g("ik"),
                    "--snn",
                    &g("snn"),
                    "--sqn-xor-ak",
                    &g("sqn_xor_ak"),
                ]);
                assert_eq!(
                    format!(
                        "{}{}",
                        v["CK'"].as_str().unwrap(),
                        v["IK'"].as_str().unwrap()
                    ),
                    out,
                    "{name}"
                );
                assert_eq!(v["S"], c["s"], "S of {name}");
                continue;
            }
            "res_star" => (
                json(&[
                    "res-star",
                    "--ck",
                    &g("ck"),
                    "--ik",
                    &g("ik"),
                    "--snn",
                    &g("snn"),
                    "--rand",
                    &g("rand"),
                    "--res",
                    &g("res"),
                ]),
                "RES*",
            ),
            "hres_star" => {
                let v = json(&[
                    "hres-star",
                    "--rand",
                    &g("rand"),
                    "--res-star",
                    &g("res_star"),
                ]);
                assert_eq!(v["HRES*"], c["out"], "{name}");
                assert_eq!(v["SHA-256 input"], c["s"], "{name}");
                continue;
            }
            "kseaf" => (
                json(&["kseaf", "--kausf", &g("kausf"), "--snn", &g("snn")]),
                "KSEAF",
            ),
            "kamf" => (
                json(&[
                    "kamf",
                    "--kseaf",
                    &g("kseaf"),
                    "--supi",
                    &g("supi"),
                    "--abba",
                    &g("abba"),
                ]),
                "KAMF",
            ),
            "alg_key" => {
                let ty = [
                    "nas-enc", "nas-int", "rrc-enc", "rrc-int", "up-enc", "up-int",
                ][c["in"]["type"].as_u64().unwrap() as usize - 1];
                (
                    json(&[
                        "alg-key",
                        "--key",
                        &g("parent"),
                        "--type",
                        ty,
                        "--alg",
                        &g("alg"),
                    ]),
                    "key",
                )
            }
            "access_key" => {
                let kinds: &[(&str, &str)] = if c["in"]["access"] == 1 {
                    &[("kgnb", "KgNB")]
                } else {
                    &[
                        ("kn3iwf", "KN3IWF"),
                        ("ktngf", "KTNGF"),
                        ("ktwif", "KTWIF"),
                        ("kwagf", "KWAGF"),
                    ]
                };
                for (k, f) in kinds {
                    let v = json(&[
                        "access-key",
                        "--kind",
                        k,
                        "--kamf",
                        &g("kamf"),
                        "--ul-count",
                        &g("count"),
                    ]);
                    assert_eq!(v[*f], c["out"], "{name} {k}");
                    assert_eq!(v["S"], c["s"], "S of {name}");
                }
                continue;
            }
            "nh" => (
                json(&["nh", "--kamf", &g("kamf"), "--sync", &g("sync")]),
                "NH",
            ),
            "kng_ran_star" => {
                let t = if g("target") == "gnb" {
                    "gnb"
                } else {
                    "ng-enb"
                };
                (
                    json(&[
                        "kng-ran-star",
                        "--key",
                        &g("base"),
                        "--target",
                        t,
                        "--pci",
                        &g("pci"),
                        "--freq",
                        &g("freq"),
                    ]),
                    "KNG-RAN*",
                )
            }
            "kamf_prime" => (
                json(&[
                    "kamf-prime",
                    "--kind",
                    &g("kind"),
                    "--kamf",
                    &g("kamf"),
                    "--count",
                    &g("count"),
                ]),
                "KAMF'",
            ),
            "kasme_prime" => (
                json(&[
                    "kamf-prime",
                    "--to",
                    "kasme",
                    "--kind",
                    &g("kind"),
                    "--kamf",
                    &g("kamf"),
                    "--count",
                    &g("count"),
                ]),
                "K'ASME",
            ),
            "kamf_from_kasme_idle" => (
                json(&[
                    "kamf-from-kasme",
                    "--kind",
                    "idle",
                    "--kasme",
                    &g("kasme"),
                    "--ul-count",
                    &g("count"),
                ]),
                "KAMF'",
            ),
            "kamf_from_kasme_handover" => (
                json(&[
                    "kamf-from-kasme",
                    "--kind",
                    "handover",
                    "--kasme",
                    &g("kasme"),
                    "--nh",
                    &g("nh"),
                ]),
                "KAMF'",
            ),
            "kasme_srvcc" => (
                json(&[
                    "kasme-srvcc",
                    "--kamf",
                    &g("kamf"),
                    "--dl-count",
                    &g("count"),
                ]),
                "KASME_SRVCC",
            ),
            "ksn" => (
                json(&["ksn", "--key", &g("key"), "--counter", &g("counter")]),
                "KSN",
            ),
            "sor_mac_iausf" => {
                let (kausf, hd, ct, dt) = (g("kausf"), g("header"), g("counter"), g("data"));
                let mut a = vec![
                    "sor-mac-iausf",
                    "--kausf",
                    kausf.as_str(),
                    "--header",
                    hd.as_str(),
                    "--counter",
                    ct.as_str(),
                ];
                if !c["in"]["data"].is_null() {
                    a.extend(["--data", dt.as_str()]);
                }
                (json(&a), "SoR-MAC-IAUSF")
            }
            "sor_mac_iue" => (
                json(&[
                    "sor-mac-iue",
                    "--kausf",
                    &g("kausf"),
                    "--counter",
                    &g("counter"),
                ]),
                "SoR-MAC-IUE",
            ),
            "upu_mac_iausf" => (
                json(&[
                    "upu-mac-iausf",
                    "--kausf",
                    &g("kausf"),
                    "--data",
                    &g("data"),
                    "--counter",
                    &g("counter"),
                ]),
                "UPU-MAC-IAUSF",
            ),
            "upu_mac_iue" => (
                json(&[
                    "upu-mac-iue",
                    "--kausf",
                    &g("kausf"),
                    "--counter",
                    &g("counter"),
                ]),
                "UPU-MAC-IUE",
            ),
            "tnap_key" => {
                let (u, f) = [("ipsec", "KTIPSec"), ("tnap", "KTNAP"), ("ft", "KFT")]
                    [c["in"]["usage"].as_u64().unwrap() as usize - 1];
                (
                    json(&["tnap-key", "--usage", u, "--parent", &g("parent")]),
                    f,
                )
            }
            "kiab" => (
                json(&[
                    "kiab",
                    "--key",
                    &g("key"),
                    "--cu-ip",
                    &g("cu_ip"),
                    "--du-ip",
                    &g("du_ip"),
                ]),
                "KIAB",
            ),
            f => panic!("unknown {f}"),
        };
        assert_eq!(v[field], out, "{name}");
        assert_eq!(v["S"], c["s"], "S of {name}");
    }
}

#[test]
fn plmn_builds_the_standard_snn_and_ip_text_is_accepted() {
    let kausf = "11".repeat(32);
    let a = json(&["kseaf", "--kausf", &kausf, "--plmn", "23415"]);
    let b = json(&[
        "kseaf",
        "--kausf",
        &kausf,
        "--snn",
        "5G:mnc015.mcc234.3gppnetwork.org",
    ]);
    assert_eq!(a["KSEAF"], b["KSEAF"]);
    let key = "22".repeat(32);
    let ip = json(&[
        "kiab", "--key", &key, "--cu-ip", "10.0.0.1", "--du-ip", "fd00::2",
    ]);
    let raw = json(&[
        "kiab",
        "--key",
        &key,
        "--cu-ip",
        "0a000001",
        "--du-ip",
        "fd000000000000000000000000000002",
    ]);
    assert_eq!(ip["KIAB"], raw["KIAB"]);
}

#[test]
fn nas_and_as_key_helpers_match_the_single_alg_key_command() {
    let kamf = "42".repeat(32);
    let v = json(&[
        "nas-keys", "--kamf", &kamf, "--enc", "nea2", "--int", "nia1",
    ]);
    let enc = json(&["alg-key", "--key", &kamf, "--type", "nas-enc", "--alg", "2"]);
    let int = json(&["alg-key", "--key", &kamf, "--type", "nas-int", "--alg", "1"]);
    assert_eq!(v["KNASenc"], enc["key"]);
    assert_eq!(v["KNASint"], int["key"]);
    let kgnb = "09".repeat(32);
    let v = json(&["as-keys", "--kgnb", &kgnb, "--enc", "2", "--int", "2"]);
    for (f, ty) in [
        ("KRRCenc", "rrc-enc"),
        ("KRRCint", "rrc-int"),
        ("KUPenc", "up-enc"),
        ("KUPint", "up-int"),
    ] {
        assert_eq!(
            v[f],
            json(&["alg-key", "--key", &kgnb, "--type", ty, "--alg", "2"])["key"],
            "{f}"
        );
    }
}

#[test]
fn input_errors_exit_1() {
    let k = "42".repeat(32);
    let ck = "00".repeat(16);
    for args in [
        vec![
            "5g",
            "kausf",
            "--ck",
            &ck,
            "--ik",
            &ck,
            "--sqn-xor-ak",
            "000000000000",
        ], // no SNN
        vec![
            "5g", "res-star", "--ck", &ck, "--ik", &ck, "--plmn", "00101", "--rand", &ck, "--res",
            "010203",
        ],
        vec!["5g", "kamf", "--kseaf", &k, "--supi", "123"],
        vec![
            "5g",
            "kng-ran-star",
            "--key",
            &k,
            "--target",
            "gnb",
            "--pci",
            "1",
            "--freq",
            "16777216",
        ],
        vec![
            "5g", "nas-keys", "--kamf", &k, "--enc", "nea9", "--int", "nia2",
        ],
        vec![
            "5g",
            "kiab",
            "--key",
            &k,
            "--cu-ip",
            "not-an-ip",
            "--du-ip",
            "10.0.0.1",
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

fn oracle(prefix: &str) -> String {
    let c = cases();
    c.iter()
        .find(|c| {
            let n = c["name"].as_str().unwrap();
            n.starts_with(prefix) && n.contains("test set 2, 00101")
        })
        .unwrap_or_else(|| panic!("no vector {prefix}"))["out"]
        .as_str()
        .unwrap()
        .to_string()
}

fn chain_args<'a>(extra: &[&'a str]) -> Vec<&'a str> {
    let mut a = vec![
        "--json",
        "chain",
        "--gen",
        "5g",
        "--k",
        "465b5ce8b199b49faa5f0a2ee238a6bc",
        "--opc",
        "cd63cb71954a9f4e48a5994e37a02baf",
        "--rand",
        "23553cbe9637a89d218ae64dae47bf35",
        "--sqn",
        "ff9bb4d0b607",
        "--amf",
        "b9b9",
        "--plmn",
        "00101",
        "--supi",
        "001010000000001",
    ];
    a.extend_from_slice(extra);
    a
}

#[test]
fn chain_5g_matches_the_oracle_chain_for_milenage_test_set_2() {
    let o = run(&chain_args(&["--ul-count", "0"]));
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["XRES*"], oracle("A.4 RES*"));
    assert_eq!(v["RES* (UE)"], oracle("A.4 RES*"));
    assert_eq!(v["HXRES*"], oracle("A.5 HRES*"));
    assert_eq!(v["KAUSF (ARPF/AUSF)"], oracle("A.2 KAUSF"));
    assert_eq!(v["KAUSF (UE)"], oracle("A.2 KAUSF"));
    assert_eq!(v["KSEAF (AUSF/SEAF)"], oracle("A.6 KSEAF"));
    assert_eq!(v["KAMF (SEAF/AMF)"], oracle("A.7 KAMF"));
    assert_eq!(v["KAMF (UE)"], oracle("A.7 KAMF"));
    assert_eq!(v["key agreement"], "OK");
    assert_eq!(v["HRES* check (SEAF)"], "OK");
    // the KgNB with UL COUNT 0 equals the A.9 command on the same KAMF
    let kg = json(&[
        "access-key",
        "--kind",
        "kgnb",
        "--kamf",
        &oracle("A.7 KAMF"),
        "--ul-count",
        "0",
    ]);
    assert_eq!(v["KgNB"], kg["KgNB"]);
    // and the NAS keys equal the helper command
    let nas = json(&[
        "nas-keys",
        "--kamf",
        &oracle("A.7 KAMF"),
        "--enc",
        "nea2",
        "--int",
        "nia2",
    ]);
    assert_eq!(v["KNASenc"], nas["KNASenc"]);
    assert_eq!(v["KNASint"], nas["KNASint"]);
}

#[test]
fn chain_5g_needs_a_supi_and_reflects_abba() {
    let mut a = chain_args(&[]);
    let pos = a.iter().position(|x| *x == "--supi").unwrap();
    a.drain(pos..pos + 2);
    assert_eq!(run(&a).status.code(), Some(1));

    let base: Value = serde_json::from_slice(&run(&chain_args(&[])).stdout).unwrap();
    let other: Value =
        serde_json::from_slice(&run(&chain_args(&["--abba", "0001"])).stdout).unwrap();
    assert_eq!(base["KAUSF (UE)"], other["KAUSF (UE)"]);
    assert_ne!(
        base["KAMF (UE)"], other["KAMF (UE)"],
        "ABBA is an input of KAMF"
    );
}

#[test]
fn chain_5g_works_with_tuak() {
    let o = run(&[
        "--json",
        "chain",
        "--gen",
        "5g",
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
        "--supi",
        "262021234567",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["key agreement"], "OK");
}
