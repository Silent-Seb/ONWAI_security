//! End-to-end tests of `onwai-sec mobility …` against the independent oracle (vectors/mobility.json).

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
    let path = format!("{}/../../vectors/mobility.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn st(c: &Value, k: &str) -> String {
    c[k].as_str()
        .unwrap_or_else(|| panic!("{k} in {c}"))
        .to_owned()
}
fn num(c: &Value, k: &str) -> String {
    c[k].as_u64()
        .unwrap_or_else(|| panic!("{k} in {c}"))
        .to_string()
}

#[test]
fn n2_matches_the_oracle_for_all_modes() {
    for c in doc()["n2"].as_array().unwrap() {
        let mode = st(c, "mode");
        let (kamf, ul, dl, chain, smc, pci, arfcn, ngksi) = (
            st(c, "kamf"),
            num(c, "ul"),
            num(c, "dl"),
            num(c, "chain_ul"),
            num(c, "smc_ul"),
            num(c, "pci"),
            num(c, "arfcn"),
            num(c, "ngksi"),
        );
        let mut args = vec![
            "mobility",
            "n2",
            "--kamf",
            &kamf,
            "--ul-count",
            &ul,
            "--dl-count",
            &dl,
            "--chain-ul-count",
            &chain,
            "--smc-ul-count",
            &smc,
            "--mode",
            &mode,
            "--pci",
            &pci,
            "--arfcn",
            &arfcn,
            "--ngksi",
            &ngksi,
        ];
        if c["algs_changed"] == true {
            args.push("--algs-changed");
        }
        let v = json(&args);
        let name = st(c, "name");
        assert_eq!(v["source: KAMF sent"], c["transfer"]["kamf"], "{name}");
        assert_eq!(
            v["source: NH (or KgNB if NCC 0)"], c["transfer"]["nh"],
            "{name}"
        );
        assert_eq!(v["target: stored NH"], c["stored"]["nh"], "{name}");
        assert_eq!(v["RAN: KNG-RAN* (A.11)"], c["ran_kgnb"], "{name}");
        assert_eq!(v["UE: KgNB"], c["ue_kgnb"], "{name}");
        assert_eq!(v["UE KgNB = RAN KNG-RAN*"], "yes", "{name}");
        match c["container"].as_str() {
            Some(want) => assert_eq!(v["target: Intra N1 container"], want, "{name}"),
            None => assert!(
                v["target: Intra N1 container"]
                    .as_str()
                    .unwrap()
                    .starts_with("none")
            ),
        }
    }
}

#[test]
fn register_and_interworking_match_the_oracle() {
    let d = doc();
    for c in d["register"].as_array().unwrap() {
        let v = json(&[
            "mobility",
            "register",
            "--kamf",
            &st(c, "kamf"),
            "--request-ul-count",
            &num(c, "request_ul"),
            "--smc-ul-count",
            &num(c, "smc_ul"),
        ]);
        assert_eq!(v["KAMF'"], c["new_kamf"]);
        assert_eq!(v["KNASint"], c["nas_int"]);
        assert_eq!(v["new initial KgNB (NCC 0)"], c["kgnb"]);
        assert_eq!(v["NH (NCC 1)"], c["nh1"]);
        assert_eq!(v["target AMF agrees"], "yes");
    }
    for c in d["to_eps"].as_array().unwrap() {
        let idle = json(&[
            "mobility",
            "to-eps",
            "--kamf",
            &st(c, "kamf"),
            "--tau-ul-count",
            &num(c, "tau_ul"),
        ]);
        assert_eq!(idle["K'ASME (A.14.1)"], c["kasme_idle"]);
        let ho = json(&[
            "mobility",
            "to-eps",
            "--kamf",
            &st(c, "kamf"),
            "--dl-count",
            &num(c, "dl"),
            "--ul-count",
            &num(c, "ul"),
            "--ue-stored-dl-count",
            &num(c, "ue_stored_dl"),
        ]);
        assert_eq!(ho["K'ASME (A.14.2)"], c["kasme_ho"]);
        assert_eq!(ho["KeNB (A.3, UL COUNT 2^32-1)"], c["kenb"]);
        assert_eq!(ho["NH"], c["nh"]);
        assert_eq!(ho["N1 mode to S1 mode container"], c["container"]);
        assert_eq!(ho["UE agrees"], "yes");
    }
    for c in d["to_5g"].as_array().unwrap() {
        let idle = json(&[
            "mobility",
            "to-5g",
            "--kasme",
            &st(c, "kasme"),
            "--tau-ul-count",
            &num(c, "tau_ul"),
        ]);
        assert_eq!(idle["KAMF' (A.15.1)"], c["kamf_idle"]);
        let ho = json(&[
            "mobility",
            "to-5g",
            "--kasme",
            &st(c, "kasme"),
            "--eksi",
            &num(c, "eksi"),
            "--nh",
            &st(c, "nh"),
            "--ncc",
            &num(c, "ncc"),
            "--eps-chain-ul-count",
            &num(c, "eps_chain_ul"),
        ]);
        assert_eq!(ho["KAMF' (A.15.2)"], c["kamf_ho"]);
        assert_eq!(ho["temporary KgNB = {NH, NCC 0}"], c["temp_kgnb"]);
        assert_eq!(ho["next NH (NCC 1)"], c["next_nh"]);
        assert_eq!(ho["S1 mode to N1 mode container"], c["container"]);
        assert_eq!(ho["UE: KAMF' agrees"], "yes");
        assert_eq!(ho["UE: container MAC"], "ok");
    }
}

#[test]
fn container_decode_checks_the_mac() {
    let d = doc();
    let c = d["to_5g"].as_array().unwrap().first().unwrap();
    let kamf = st(c, "kamf_ho");
    // KNASint = A.8 with NIA2 from the mapped KAMF': take it from the tool's own `5g nas-keys`
    let keys = json(&[
        "5g", "nas-keys", "--kamf", &kamf, "--enc", "2", "--int", "2",
    ]);
    let int_key = keys["KNASint"].as_str().unwrap().to_owned();
    let ok = json(&[
        "mobility",
        "container",
        "--kind",
        "s1-to-n1",
        "--value",
        &st(c, "container"),
        "--knas-int",
        &int_key,
    ]);
    assert_eq!(ok["NAS MAC"], "ok");
    assert_eq!(ok["NCC"], num(c, "ncc"));
    let mut bad = st(c, "container");
    bad.replace_range(0..2, if &bad[0..2] == "00" { "01" } else { "00" });
    let o = run(&[
        "mobility",
        "container",
        "--kind",
        "s1-to-n1",
        "--value",
        &bad,
        "--knas-int",
        &int_key,
    ]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("MAC"));
    // without a key the fields are only decoded
    let only = json(&[
        "mobility",
        "container",
        "--kind",
        "s1-to-n1",
        "--value",
        &bad,
    ]);
    assert!(only.get("NAS MAC").is_none());
    // an Intra N1 container from an N2 case
    let n2 = d["n2"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["container"].is_string())
        .unwrap();
    let k = if n2["mode"] == "horizontal" {
        st(&n2["transfer"], "kamf")
    } else {
        st(n2, "kamf")
    };
    let keys = json(&["5g", "nas-keys", "--kamf", &k, "--enc", "2", "--int", "2"]);
    let v = json(&[
        "mobility",
        "container",
        "--kind",
        "intra",
        "--value",
        &st(n2, "container"),
        "--knas-int",
        keys["KNASint"].as_str().unwrap(),
    ]);
    assert_eq!(v["NAS MAC"], "ok");
}
