//! End-to-end tests of `onwai-sec suci …` against the TS 33.501 C.4 data (vectors/suci_spec.json) and the independent oracle
//! (vectors/suci.json).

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
    c[n].as_str()
        .unwrap_or_else(|| panic!("{n} in {c}"))
        .to_owned()
}

fn scheme_arg(c: &Value) -> String {
    st(c, "scheme").to_lowercase()
}

#[test]
fn conceal_reproduces_the_spec_and_oracle_data() {
    let mut all = load("suci_spec.json");
    all.extend(load("suci.json"));
    for c in all {
        let mut args: Vec<String> = vec![
            "suci".into(),
            "conceal".into(),
            "--scheme".into(),
            scheme_arg(&c),
        ];
        if c["supi_type"] == 0 {
            args.extend([
                "--plmn".into(),
                format!("{}{}", st(&c, "mcc"), st(&c, "mnc")),
                "--msin".into(),
                st(&c, "msin"),
            ]);
        } else {
            args.push(format!("--nai={}@{}", st(&c, "username"), st(&c, "realm")));
        }
        if c.get("hn_public").is_some() {
            args.extend([
                "--hn-public".into(),
                st(&c, "hn_public"),
                "--ephemeral-private".into(),
                st(&c, "eph_private"),
            ]);
        }
        if let Some(id) = c.get("hn_key_id") {
            args.extend(["--hn-key-id".into(), id.to_string()]);
        }
        if let Some(ri) = c.get("ri") {
            args.extend(["--routing-indicator".into(), ri.as_str().unwrap().into()]);
        }
        if c.get("hn_public").is_some() && c.get("hn_key_id").is_none() {
            args.extend(["--hn-key-id".into(), "1".into()]);
        }
        let a: Vec<&str> = args.iter().map(String::as_str).collect();
        let v = json(&a);
        assert_eq!(v["scheme_output"], st(&c, "scheme_output"), "{args:?}");
        if let Some(mi) = c.get("mobile_identity") {
            assert_eq!(v["mobile_identity"], *mi, "{args:?}");
            assert_eq!(v["suci_nai"], c["nai"], "{args:?}");
        }
        if let Some(sbi) = c.get("sbi") {
            assert_eq!(v["suci"], *sbi, "{args:?}");
        }
    }
}

#[test]
fn deconceal_and_decode_take_every_encoding() {
    for c in load("suci.json")
        .into_iter()
        .filter(|c| c["scheme"] != "null")
        .take(12)
    {
        let supi = st(&c, "supi");
        for form in [
            vec!["--suci".to_owned(), st(&c, "nai")],
            vec!["--mobile-identity".to_owned(), st(&c, "mobile_identity")],
            vec![
                "--lv-e".to_owned(),
                format!(
                    "{:04x}{}",
                    st(&c, "mobile_identity").len() / 2,
                    st(&c, "mobile_identity")
                ),
            ],
        ] {
            let mut args = vec!["suci", "deconceal", "--hn-private"];
            let pk = st(&c, "hn_private");
            args.push(&pk);
            args.extend(form.iter().map(String::as_str));
            let mnc_len = c.get("mnc").map(|m| m.as_str().unwrap().len().to_string());
            if let Some(m) = &mnc_len {
                args.extend(["--mnc-len", m]);
            }
            let v = json(&args);
            assert_eq!(v["supi"], supi, "{args:?}");
            assert_eq!(v["mac_check"], "ok");
        }
        if let Some(sbi) = c.get("sbi") {
            let v = json(&["suci", "decode", "--suci", sbi.as_str().unwrap()]);
            assert_eq!(v["scheme_output"], c["scheme_output"]);
        }
    }
}

#[test]
fn wrong_key_and_garbage_exit_with_code_one() {
    let c = load("suci.json")
        .into_iter()
        .find(|c| c["scheme"] == "A")
        .unwrap();
    let o = run(&[
        "suci",
        "deconceal",
        "--hn-private",
        &"42".repeat(32),
        "--suci",
        &st(&c, "nai"),
    ]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("MAC"));
    let o = run(&["suci", "decode", "--suci", "suci-0-1"]);
    assert_eq!(o.status.code(), Some(1));
    let o = run(&[
        "suci", "conceal", "--scheme", "a", "--plmn", "00101", "--msin", "1",
    ]);
    assert_eq!(o.status.code(), Some(1)); // no --hn-public
    // exactly one input form
    let o = run(&["suci", "decode"]);
    assert_eq!(o.status.code(), Some(1));
}

#[test]
fn keygen_derives_the_c4_public_keys_and_x963_matches() {
    let v = json(&[
        "suci",
        "keygen",
        "--profile",
        "a",
        "--private",
        "c53c22208b61860b06c62e5406a7b330c2b577aa5558981510d128247d38bd1d",
    ]);
    assert_eq!(
        v["public_key"],
        "5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650"
    );
    let v = json(&[
        "suci",
        "keygen",
        "--profile",
        "b",
        "--private",
        "F1AB1074477EBCC7F554EA1C5FC368B1616730155E0041AC447D6301975FECDA",
    ]);
    assert_eq!(
        v["public_key"],
        "0272da71976234ce833a6907425867b82e074d44ef907dfb4b3e21c1c2256ebcd1"
    );
    // a fresh pair is valid and different each time
    let a = json(&["suci", "keygen", "--profile", "b"]);
    let b = json(&["suci", "keygen", "--profile", "b"]);
    assert_ne!(a["private_key"], b["private_key"]);
    let again = json(&[
        "suci",
        "keygen",
        "--profile",
        "b",
        "--private",
        a["private_key"].as_str().unwrap(),
    ]);
    assert_eq!(again["public_key"], a["public_key"]);
    // X9.63 on the C.4.3.1 shared secret and ephemeral key gives EK ‖ ICB ‖ MK
    let k = json(&[
        "suci",
        "x963",
        "--z",
        "028ddf890ec83cdf163947ce45f6ec1a0e3070ea5fe57e2b1f05139f3e82422a",
        "--info",
        "b2e92f836055a255837debf850b528997ce0201cb82adfe4be1f587d07d8457d",
        "--len",
        "64",
    ]);
    assert_eq!(
        k["key_data"],
        "2ba342cabd2b3b1e5e4e890da11b65f6e2622cb0cdd08204e721c8ea9b95a7c6d9846966fb7cf5fcf11266c5957dea60b83fff2b7c940690a4bfe57b1eb52bd2"
    );
}

#[test]
fn explain_shows_the_intermediate_keys_only_when_asked() {
    let args = [
        "suci",
        "conceal",
        "--scheme",
        "b",
        "--plmn",
        "274012",
        "--msin",
        "001002086",
        "--hn-key-id",
        "1",
        "--hn-public",
        "0272DA71976234CE833A6907425867B82E074D44EF907DFB4B3E21C1C2256EBCD1",
        "--ephemeral-private",
        "99798858A1DC6A2C68637149A4B1DBFD1FDFF5ADDD62A2142F06699ED7602529",
    ];
    let plain = String::from_utf8(run(&args).stdout).unwrap();
    assert!(!plain.contains("8a65c3aed80295c12bd55087e965702a"));
    let mut with = vec!["--explain"];
    with.extend_from_slice(&args);
    let o = String::from_utf8(run(&with).stdout).unwrap();
    for expect in [
        "6c7e6518980025b982fbb2ff746e3c2e85a196d252099a7ad23ea7b4c0959cae",
        "8a65c3aed80295c12bd55087e965702a",
        "ef285b4061c3baee858ab6ec68487dae",
        "a5ebac0bc48d9cf7ae5ce39cd840ac6c761aec04078fab954d634f923e901c64",
        "46a33fc271",
        "6ac7dae96aa30a4d",
    ] {
        assert!(o.contains(expect), "missing {expect} in\n{o}");
    }
}
