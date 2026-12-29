//! End-to-end tests of `onwai-sec nas …` against the independent oracle (vectors/nas.json).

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
    let path = format!("{}/../../vectors/nas.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// The cases of both oracle files.
fn cases() -> Vec<Value> {
    ["nas.json", "nas_eps.json"]
        .iter()
        .flat_map(|file| {
            let path = format!("{}/../../vectors/{file}", env!("CARGO_MANIFEST_DIR"));
            let d: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
            d["cases"].as_array().unwrap().clone()
        })
        .collect()
}

fn st(c: &Value, k: &str) -> String {
    c[k].as_str()
        .unwrap_or_else(|| panic!("{k} in {c}"))
        .to_owned()
}
fn num(c: &Value, k: &str) -> String {
    c[k].as_u64().unwrap().to_string()
}

#[test]
fn protect_and_decrypt_match_the_oracle() {
    for c in &cases() {
        let generation = if st(c, "gen") == "5g" { "5g" } else { "4g" };
        let dir = if c["dir"] == 0 { "ul" } else { "dl" };
        let (plain, prot) = (st(c, "plain"), st(c, "protected"));
        let (kint, kenc, ia, ea, conn, count, ht) = (
            st(c, "kint"),
            st(c, "kenc"),
            num(c, "int_alg"),
            num(c, "enc_alg"),
            num(c, "conn"),
            num(c, "count"),
            num(c, "htype"),
        );
        let common = [
            "--gen",
            generation,
            "--knas-int",
            &kint,
            "--knas-enc",
            &kenc,
            "--int-alg",
            &ia,
            "--enc-alg",
            &ea,
            "--dir",
            dir,
            "--connection",
            &conn,
        ];
        let mut args = vec!["nas", "protect"];
        args.extend(common);
        args.extend(["--plain", &plain, "--count", &count, "--header-type", &ht]);
        assert_eq!(json(&args)["protected NAS PDU"], c["protected"]);

        let mut args = vec!["nas", "decrypt"];
        args.extend(common);
        let overflow = (c["count"].as_u64().unwrap() >> 8).to_string();
        args.extend(["--pdu", &prot, "--overflow", &overflow]);
        let v = json(&args);
        // an EMM TRANSPORT message carries a data container, not a NAS message
        let what = if c["htype"] == 11 {
            "data container"
        } else {
            "plain NAS message"
        };
        assert_eq!(v[what], c["plain"]);
        // the overflow can also be searched for, when the MAC is real
        let mut args = vec!["nas", "decrypt"];
        args.extend(common);
        args.extend(["--pdu", &prot, "--search-overflow", "65535"]);
        if c["int_alg"] != 0 {
            let v = json(&args);
            assert_eq!(v[what], c["plain"]);
            assert!(
                v["NAS COUNT"]
                    .as_str()
                    .unwrap()
                    .starts_with(&format!("{} ", c["count"]))
            );
        } else {
            assert_eq!(run(&args).status.code(), Some(1));
        }
    }
}

#[test]
fn wrong_inputs_exit_with_code_one() {
    let c = cases()
        .iter()
        .find(|c| c["int_alg"] == 2 && c["gen"] == "5g")
        .unwrap()
        .clone();
    let (kint, kenc, ia, ea, conn) = (
        st(&c, "kint"),
        st(&c, "kenc"),
        num(&c, "int_alg"),
        num(&c, "enc_alg"),
        num(&c, "conn"),
    );
    let dir = if c["dir"] == 0 { "ul" } else { "dl" };
    let other = if c["dir"] == 0 { "dl" } else { "ul" };
    let base = |dir: &'static str| -> Vec<String> {
        [
            "nas",
            "decrypt",
            "--gen",
            "5g",
            "--knas-int",
            &kint,
            "--knas-enc",
            &kenc,
            "--int-alg",
            &ia,
            "--enc-alg",
            &ea,
            "--dir",
            dir,
            "--connection",
            &conn,
            "--pdu",
            &st(&c, "protected"),
        ]
        .iter()
        .map(|s| s.to_string())
        .collect()
    };
    let run_with = |args: Vec<String>| run(&args.iter().map(String::as_str).collect::<Vec<_>>());
    let wrong_dir = run_with(base(if other == "ul" { "ul" } else { "dl" }));
    assert_eq!(wrong_dir.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&wrong_dir.stderr).contains("MAC"));
    let _ = dir;
    // a plain message is not security protected
    let o = run(&[
        "nas",
        "decrypt",
        "--gen",
        "5g",
        "--knas-int",
        &kint,
        "--dir",
        "ul",
        "--pdu",
        "7e005d",
    ]);
    assert_eq!(o.status.code(), Some(1));
    // header types 2 and 4 need KNASenc
    let mut a = vec![
        "nas",
        "protect",
        "--gen",
        "5g",
        "--knas-int",
        &kint,
        "--dir",
        "ul",
        "--plain",
        "7e005e",
        "--count",
        "0",
        "--header-type",
        "2",
    ];
    assert_eq!(run(&a).status.code(), Some(1));
    let last = a.len() - 1;
    a[last] = "7";
    assert_eq!(run(&a).status.code(), Some(1));
}

#[test]
fn decode_shows_the_header_without_keys() {
    let v = json(&["nas", "decode", "--gen", "5g", "--pdu", "7e005d0102"]);
    assert_eq!(v["message"], "5GMM Security mode command");
    let c = cases()
        .iter()
        .find(|c| c["gen"] == "5g" && c["htype"] == 2)
        .unwrap()
        .clone();
    let v = json(&[
        "nas",
        "decode",
        "--gen",
        "5g",
        "--pdu",
        &st(&c, "protected"),
    ]);
    assert_eq!(v["security header type"], "2");
    assert_eq!(
        v["sequence number"],
        (c["count"].as_u64().unwrap() & 0xFF).to_string()
    );
    let sr = &doc()["service_request"][0];
    let v = json(&["nas", "decode", "--gen", "4g", "--pdu", &st(sr, "message")]);
    assert!(v["security"].as_str().unwrap().contains("SERVICE REQUEST"));
}

#[test]
fn the_nas_message_container_round_trips_through_protect_and_decrypt() {
    // REGISTRATION REQUEST: requested NSSAI (non-cleartext) and UE security capability (cleartext), TS 24.501 4.4.6
    let full = "7e004179000 4f2010203 2e02f0f0 2f03020101".replace(' ', "");
    let int = "11".repeat(16);
    let enc = "22".repeat(16);
    let keys = [
        "--gen",
        "5g",
        "--knas-int",
        &int,
        "--knas-enc",
        &enc,
        "--int-alg",
        "2",
        "--enc-alg",
        "2",
        "--dir",
        "ul",
    ];
    let mut a = vec!["nas", "protect"];
    a.extend_from_slice(&keys);
    a.extend_from_slice(&["--plain", &full, "--count", "3", "--container"]);
    let p = json(&a);
    let pdu = p["protected NAS PDU"].as_str().unwrap().to_owned();
    // the NSSAI IE (2F 03 02 01 01) is not visible in the clear
    assert!(!pdu.contains("2f03020101"));
    assert!(
        p["plain message with NAS message container"]
            .as_str()
            .unwrap()
            .contains("71")
    );

    let mut d = vec!["nas", "decrypt"];
    d.extend_from_slice(&keys);
    d.extend_from_slice(&["--pdu", &pdu]);
    let v = json(&d);
    assert_eq!(v["NAS message container, deciphered"], full.as_str());
    assert!(
        v["initial message"]
            .as_str()
            .unwrap()
            .contains("Registration request")
    );

    // without the ciphering key the container is reported, not read
    let d = vec![
        "nas",
        "decrypt",
        "--gen",
        "5g",
        "--knas-int",
        &int,
        "--int-alg",
        "2",
        "--dir",
        "ul",
        "--pdu",
        &pdu,
    ];
    let v = json(&d);
    assert!(
        v["NAS message container"]
            .as_str()
            .unwrap()
            .contains("--knas-enc")
    );

    // refused where the rule does not apply
    for extra in [
        vec!["--gen", "4g"],
        vec!["--dir", "dl"],
        vec!["--header-type", "2"],
    ] {
        let mut b = vec![
            "nas",
            "protect",
            "--knas-int",
            &int,
            "--knas-enc",
            &enc,
            "--plain",
            &full,
            "--count",
            "3",
            "--container",
        ];
        let mut have_gen = false;
        let mut have_dir = false;
        for w in extra.chunks(2) {
            have_gen |= w[0] == "--gen";
            have_dir |= w[0] == "--dir";
        }
        if !have_gen {
            b.extend_from_slice(&["--gen", "5g"]);
        }
        if !have_dir {
            b.extend_from_slice(&["--dir", "ul"]);
        }
        b.extend_from_slice(&extra);
        let o = run(&b);
        assert!(!o.status.success(), "{b:?}");
    }
}

#[test]
fn decode_lists_the_optional_ies_of_a_plain_initial_message() {
    let v = json(&[
        "nas",
        "decode",
        "--gen",
        "5g",
        "--pdu",
        "7e0041790004f20102032e02f0f02f03020101",
    ]);
    let ies = v["optional IEs (TS 24.501 4.4.6)"].as_str().unwrap();
    assert!(ies.contains("0x2e (cleartext, 4 octets)"), "{ies}");
    assert!(ies.contains("0x2f (non-cleartext, 5 octets)"), "{ies}");
    // an unknown IEI is reported, not guessed
    let v = json(&[
        "nas",
        "decode",
        "--gen",
        "5g",
        "--pdu",
        "7e0041790004f2010203ee00",
    ]);
    assert!(v["optional IEs"].as_str().unwrap().contains("not read"));
    // other messages have no such line
    let v = json(&["nas", "decode", "--gen", "5g", "--pdu", "7e005e"]);
    assert!(v.get("optional IEs (TS 24.501 4.4.6)").is_none());
}
