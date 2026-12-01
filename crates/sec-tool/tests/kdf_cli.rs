//! End-to-end tests of `onwai-sec kdf`: the binary must reproduce the oracle vectors and report errors with exit code 1.

use std::process::{Command, Output};

use serde_json::Value;

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_onwai-sec"))
        .args(args)
        .output()
        .expect("run onwai-sec")
}

fn vectors() -> Vec<Value> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/kdf.json");
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    doc["cases"].as_array().unwrap().clone()
}

#[test]
fn json_output_matches_every_oracle_vector() {
    for c in vectors() {
        let mut args = vec![
            "--json",
            "kdf",
            "--key",
            c["key"].as_str().unwrap(),
            "--fc",
            c["fc"].as_str().unwrap(),
        ];
        for p in c["params"].as_array().unwrap() {
            args.push("--p");
            args.push(p.as_str().unwrap());
        }
        let o = run(&args);
        assert!(
            o.status.success(),
            "{}: {}",
            c["name"],
            String::from_utf8_lossy(&o.stderr)
        );
        let v: Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(v["output"], c["out"], "{}", c["name"]);
    }
}

#[test]
fn explain_shows_s_and_truncations() {
    let c = &vectors()[0];
    let mut args = vec![
        "--json",
        "--explain",
        "kdf",
        "--key",
        c["key"].as_str().unwrap(),
        "--fc",
        c["fc"].as_str().unwrap(),
        "--lsb",
        "16",
        "--msb",
        "4",
    ];
    for p in c["params"].as_array().unwrap() {
        args.push("--p");
        args.push(p.as_str().unwrap());
    }
    let v: Value = serde_json::from_slice(&run(&args).stdout).unwrap();
    assert_eq!(v["S"], c["s"]);
    let out = c["out"].as_str().unwrap();
    assert_eq!(v["lsb128"].as_str().unwrap(), &out[32..]);
    assert_eq!(v["msb32"].as_str().unwrap(), &out[..8]);
    assert!(v["fc"].as_str().unwrap().contains("TS 33.401"));
}

#[test]
fn text_output_and_empty_parameter() {
    let o = run(&["kdf", "--key", "00", "--fc", "01", "--p", ""]);
    assert!(o.status.success());
    let text = String::from_utf8(o.stdout).unwrap();
    assert!(text.contains("output"), "{text}");
}

#[test]
fn invalid_input_exits_with_1() {
    for args in [
        vec!["kdf", "--key", "zz", "--fc", "01"],
        vec!["kdf", "--key", "00", "--fc", "ff"],
        vec!["kdf", "--key", "00", "--fc", "0102"],
        vec!["kdf", "--key", "00", "--fc", "01", "--p", "abc"],
        vec!["kdf", "--key", "00", "--fc", "01", "--lsb", "33"],
    ] {
        let o = run(&args);
        assert_eq!(o.status.code(), Some(1), "{args:?}");
        assert!(
            String::from_utf8_lossy(&o.stderr).starts_with("onwai-sec:"),
            "{args:?}"
        );
    }
}
