//! `onwai-sec selftest`: the table, the JSON form, the suite selection and the exit codes.

use std::process::{Command, Output};

use serde_json::Value;

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_onwai-sec"))
        .args(args)
        .output()
        .expect("run onwai-sec")
}

#[test]
fn the_table_has_one_row_per_suite_and_exits_zero() {
    let o = run(&["selftest"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let t = String::from_utf8(o.stdout).unwrap();
    for name in sec_tool::selftest::SUITES {
        assert!(
            t.lines().any(|l| l.trim_start().starts_with(name)),
            "no row for {name}\n{t}"
        );
    }
    assert!(t.contains("0 fail"), "{t}");
    assert!(
        t.contains("7 skipped"),
        "the SNOW 3G sets are reported as skipped, not as passed:\n{t}"
    );
    assert!(!t.contains("FAIL"));
}

#[test]
fn json_has_counts_and_per_suite_objects() {
    let o = run(&["--json", "selftest"]);
    assert!(o.status.success());
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["counts"]["fail"], 0);
    assert!(v["counts"]["pass"].as_u64().unwrap() >= 700);
    assert_eq!(v["counts"]["skipped"], 7);
    let suites = v["suites"].as_object().unwrap();
    assert_eq!(suites.len(), sec_tool::selftest::SUITES.len());
    assert_eq!(suites["ciphers"]["skipped"], 7);
    assert_eq!(suites["nas"]["fail"], 0);
    assert!(suites["5gs"]["source"].as_str().unwrap().contains("oracle"));
}

#[test]
fn suites_can_be_selected_listed_and_unknown_names_fail() {
    let o = run(&["--json", "selftest", "--suite", "kdf", "--suite", "nas"]);
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["suites"].as_object().unwrap().len(), 2);
    let l = run(&["selftest", "--list"]);
    assert!(l.status.success());
    assert!(String::from_utf8(l.stdout).unwrap().contains("Annex A"));
    let bad = run(&["selftest", "--suite", "nope"]);
    assert_eq!(bad.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("unknown suite"));
}

#[test]
fn explain_lists_every_check() {
    let o = run(&[
        "--explain",
        "selftest",
        "--suite",
        "suci-spec",
        "--suite",
        "ciphers",
    ]);
    let t = String::from_utf8(o.stdout).unwrap();
    assert!(
        t.contains("ok suci-spec") && t.contains("TS 33.501 C.4.3.1"),
        "{t}"
    );
    assert!(
        t.contains("skipped ciphers") && t.contains("SNOW 3G"),
        "{t}"
    );
}
