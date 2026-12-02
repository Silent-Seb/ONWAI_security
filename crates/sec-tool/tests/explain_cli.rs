//! `--explain` on the commands added in steps 10-12 shows the KDF strings and the algorithm inputs.

use std::process::Command;

fn out(args: &[&str]) -> String {
    let o = Command::new(env!("CARGO_BIN_EXE_onwai-sec"))
        .args(args)
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8(o.stdout).unwrap()
}

const K: &str = "0707070707070707070707070707070707070707070707070707070707070707";

#[test]
fn mobility_shows_the_kdf_strings() {
    let plain = out(&["mobility", "to-eps", "--kamf", K, "--dl-count", "20"]);
    assert!(!plain.contains("S of"));
    let t = out(&[
        "--explain",
        "mobility",
        "to-eps",
        "--kamf",
        K,
        "--dl-count",
        "20",
    ]);
    assert!(
        t.contains("S of K'ASME (A.14.2)") && t.contains("74000000140004"),
        "{t}"
    );
    let t = out(&[
        "--explain",
        "mobility",
        "register",
        "--kamf",
        K,
        "--request-ul-count",
        "5",
        "--smc-ul-count",
        "6",
    ]);
    // FC 0x72, P0 = DIRECTION 00 (L0 0001), P1 = COUNT 00000005 (L1 0004)
    assert!(t.contains("72000001000000050004"), "{t}");
}

#[test]
fn nas_shows_the_algorithm_inputs_and_the_mac_input() {
    let t = out(&[
        "--explain",
        "nas",
        "protect",
        "--gen",
        "5g",
        "--knas-int",
        "00112233445566778899aabbccddeeff",
        "--dir",
        "dl",
        "--plain",
        "7e005e",
        "--count",
        "0x102",
        "--header-type",
        "1",
        "--connection",
        "2",
    ]);
    // COUNT 0x00000102, BEARER 2, DIRECTION 1: header 00000102 | 2<<3 | 1<<2 = 0x14
    assert!(t.contains("0000010214000000"), "{t}");
    assert!(
        t.contains("MAC input (SN ‖ message)") && t.contains("027e005e"),
        "{t}"
    );
}

#[test]
fn n3gpp_shows_the_a9_and_a22_strings() {
    let t = out(&[
        "--explain",
        "n3gpp",
        "keys",
        "--kamf",
        K,
        "--access",
        "trusted",
        "--ul-count",
        "1",
    ]);
    assert!(t.contains("6e000000010004020001"), "{t}");
    assert!(
        t.contains("84010001") && t.contains("84020001") && t.contains("84030001"),
        "{t}"
    );
}
