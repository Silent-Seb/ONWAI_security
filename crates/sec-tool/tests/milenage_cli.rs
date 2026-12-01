//! End-to-end tests of `onwai-sec milenage` against the TS 35.207 / 35.208 vectors.

use std::process::{Command, Output};

use serde_json::Value;

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_onwai-sec"))
        .args(args)
        .output()
        .expect("run onwai-sec")
}

fn cases() -> Vec<Value> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/milenage.json");
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    doc["cases"].as_array().unwrap().clone()
}

#[test]
fn every_vector_through_the_binary() {
    for c in cases() {
        let s = |n: &str| c[n].as_str().unwrap().to_string();
        for use_op in [true, false] {
            let (key, val) = if use_op {
                ("--op", s("op"))
            } else {
                ("--opc", s("opc"))
            };
            let o = run(&[
                "--json",
                "milenage",
                "--k",
                &s("k"),
                key,
                &val,
                "--rand",
                &s("rand"),
                "--sqn",
                &s("sqn"),
                "--amf",
                &s("amf"),
            ]);
            assert!(
                o.status.success(),
                "{}: {}",
                c["name"],
                String::from_utf8_lossy(&o.stderr)
            );
            let v: Value = serde_json::from_slice(&o.stdout).unwrap();
            assert_eq!(v["OPc"], c["opc"]);
            assert_eq!(v["f1  MAC-A"], c["f1"]);
            assert_eq!(v["f1* MAC-S"], c["f1_star"]);
            assert_eq!(v["f2  RES"], c["f2"]);
            assert_eq!(v["f3  CK"], c["f3"]);
            assert_eq!(v["f4  IK"], c["f4"]);
            assert_eq!(v["f5  AK"], c["f5"]);
            assert_eq!(v["f5* AK"], c["f5_star"]);
        }
    }
}

#[test]
fn without_sqn_only_f2_to_f5_star() {
    let c = &cases()[0];
    let s = |n: &str| c[n].as_str().unwrap().to_string();
    let o = run(&[
        "--json",
        "--explain",
        "milenage",
        "--k",
        &s("k"),
        "--opc",
        &s("opc"),
        "--rand",
        &s("rand"),
    ]);
    assert!(o.status.success());
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert!(v.get("f1  MAC-A").is_none());
    assert_eq!(v["f3  CK"], c["f3"]);
    assert!(v.get("TEMP").is_some() && v.get("OUT2").is_some() && v.get("OUT1").is_none());
}

#[test]
fn usage_and_input_errors() {
    let k = "465b5ce8b199b49faa5f0a2ee238a6bc";
    let r = "23553cbe9637a89d218ae64dae47bf35";
    // --op and --opc together, neither, --sqn without --amf: usage errors (clap, exit 2)
    for args in [
        vec!["milenage", "--k", k, "--op", k, "--opc", k, "--rand", r],
        vec!["milenage", "--k", k, "--rand", r],
        vec![
            "milenage",
            "--k",
            k,
            "--opc",
            k,
            "--rand",
            r,
            "--sqn",
            "000000000001",
        ],
    ] {
        assert_eq!(run(&args).status.code(), Some(2), "{args:?}");
    }
    // bad lengths: exit 1 with a message that names the option
    let o = run(&["milenage", "--k", "00", "--opc", k, "--rand", r]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("--k"));
}
