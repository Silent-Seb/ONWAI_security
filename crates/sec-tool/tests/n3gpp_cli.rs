//! End-to-end tests of `onwai-sec n3gpp …` against the independent oracle (vectors/n3gpp.json).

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

fn doc() -> Value {
    let path = format!("{}/../../vectors/n3gpp.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn st(c: &Value, k: &str) -> String {
    c[k].as_str()
        .unwrap_or_else(|| panic!("{k} in {c}"))
        .to_owned()
}

#[test]
fn keys_match_the_oracle() {
    for c in doc()["keys"].as_array().unwrap() {
        let kamf = st(c, "kamf");
        let ul = c["ul"].as_u64().unwrap().to_string();
        let u = json(&[
            "n3gpp",
            "keys",
            "--kamf",
            &kamf,
            "--access",
            "untrusted",
            "--ul-count",
            &ul,
        ]);
        assert_eq!(u["KN3IWF (the IKEv2 MSK)"], c["access_key"]);
        let t = json(&[
            "n3gpp",
            "keys",
            "--kamf",
            &kamf,
            "--access",
            "trusted",
            "--ul-count",
            &ul,
        ]);
        assert_eq!(t["KTNGF"], c["access_key"]);
        assert_eq!(t["KTIPSec (IKEv2 PSK, usage 0x01)"], c["ktipsec"]);
        assert_eq!(t["KTNAP (802.11 PMK, usage 0x02)"], c["ktnap"]);
        assert_eq!(t["KFT (802.11 FT root, usage 0x03)"], c["kft"]);
        let n = json(&["n3gpp", "keys", "--kamf", &kamf, "--access", "n5cw"]);
        assert_eq!(n["KTWIF"], c["n5cw_ktwif"]);
        assert_eq!(n["KTNAP (802.11 PMK, usage 0x02)"], c["n5cw_ktnap"]);
        let w = json(&[
            "n3gpp",
            "keys",
            "--kamf",
            &kamf,
            "--access",
            "wireline",
            "--ul-count",
            &ul,
        ]);
        assert_eq!(w["KWAGF"], c["access_key"]);
        let a = json(&["n3gpp", "keys", "--kamf", &kamf, "--access", "aun3"]);
        assert_eq!(a["PMK (= KWAGF)"], c["n5cw_ktwif"]);
        let m = json(&["n3gpp", "aun3-pmk", "--msk", &st(c, "msk")]);
        assert_eq!(m["PMK (first 256 bits of the MSK)"], c["aun3_pmk"]);
    }
}

#[test]
fn ike_auth_matches_and_checks() {
    for c in doc()["ikev2"].as_array().unwrap() {
        let prf = match c["prf"].as_u64().unwrap() {
            2 => "sha1",
            5 => "sha256",
            6 => "sha384",
            _ => "sha512",
        };
        let args = [
            "n3gpp",
            "ike-auth",
            "--prf",
            prf,
            "--secret",
            &st(c, "secret"),
            "--real-message",
            &st(c, "real_message"),
            "--peer-nonce",
            &st(c, "peer_nonce"),
            "--sk-p",
            &st(c, "sk_p"),
            "--id-body",
            &st(c, "id_body"),
        ];
        let v = json(&args);
        assert_eq!(v["AUTH"], c["auth"]);
        let mut with = args.to_vec();
        let auth = st(c, "auth");
        with.extend(["--expect", &auth]);
        assert_eq!(json(&with)["check"], "ok");
        let mut wrong = st(c, "auth");
        wrong.replace_range(0..2, if &wrong[0..2] == "00" { "01" } else { "00" });
        let mut bad = args.to_vec();
        bad.extend(["--expect", &wrong]);
        assert_eq!(run(&bad).status.code(), Some(1));
    }
    // --explain shows the intermediate values
    let c = &doc()["ikev2"][0];
    let o = run(&[
        "--explain",
        "n3gpp",
        "ike-auth",
        "--prf",
        "sha1",
        "--secret",
        &st(c, "secret"),
        "--real-message",
        &st(c, "real_message"),
        "--peer-nonce",
        &st(c, "peer_nonce"),
        "--sk-p",
        &st(c, "sk_p"),
        "--id-body",
        &st(c, "id_body"),
    ]);
    let text = String::from_utf8(o.stdout).unwrap();
    assert!(text.contains(&st(c, "maced_id")) && text.contains(&st(c, "key_pad")));
}

#[test]
fn eap5g_decodes() {
    for c in doc()["eap5g"].as_array().unwrap() {
        let v = json(&["n3gpp", "eap5g", "--packet", &st(c, "packet")]);
        assert_eq!(v["extensions"], c["extensions"]);
        assert_eq!(v["identifier"], c["identifier"].to_string());
    }
    assert_eq!(
        run(&["n3gpp", "eap5g", "--packet", "0101000504"])
            .status
            .code(),
        Some(1)
    );
}
