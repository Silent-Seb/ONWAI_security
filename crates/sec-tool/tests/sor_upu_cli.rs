//! `onwai-sec sor-upu …`: building and decoding the SOR and UE parameters update containers, with the MAC checks.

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
    a.extend(args);
    let o = run(&a);
    assert!(
        o.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    serde_json::from_slice(&o.stdout).unwrap()
}

const KAUSF: &str = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";

#[test]
fn sor_build_then_decode_with_the_mac_check_and_the_acknowledgement() {
    let b = json(&[
        "sor-upu",
        "sor-build",
        "--kausf",
        KAUSF,
        "--counter",
        "7",
        "--list-indication",
        "--ack",
        "--data",
        "00f1104000",
        "--iei",
        "73",
    ]);
    let ie = b["information element"].as_str().unwrap();
    assert!(ie.starts_with("730018"), "{ie}"); // IEI, length 1 + 16 + 2 + 5 = 24
    let d = json(&[
        "sor-upu",
        "sor-decode",
        "--ie",
        ie,
        "--iei",
        "73",
        "--kausf",
        KAUSF,
    ]);
    assert_eq!(d["SoR-MAC-IAUSF check"], "OK");
    assert_eq!(d["CounterSOR"], "7");
    assert_eq!(d["acknowledgement requested"], "yes");
    assert_eq!(d["data beyond octet 22"], "00f1104000");
    assert_eq!(
        d["SoR-MAC-IUE for the acknowledgement"],
        b["expected SoR-XMAC-IUE"]
    );

    // the UE's acknowledgement: header 03 (data type 1, ME supports SOR-CMCI) and the SoR-MAC-IUE
    let ack = format!("73001103{}", b["expected SoR-XMAC-IUE"].as_str().unwrap());
    let d = json(&[
        "sor-upu",
        "sor-decode",
        "--ie",
        &ack,
        "--iei",
        "73",
        "--kausf",
        KAUSF,
        "--counter",
        "7",
    ]);
    assert_eq!(d["SoR-MAC-IUE check"], "OK");
    assert_eq!(d["ME supports SOR-CMCI"], "yes");
    // a wrong counter fails with exit code 1
    let o = run(&[
        "sor-upu",
        "sor-decode",
        "--ie",
        &ack,
        "--iei",
        "73",
        "--kausf",
        KAUSF,
        "--counter",
        "8",
    ]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stdout).contains("FAILED"));
}

#[test]
fn a_changed_container_fails_the_check_and_garbage_is_an_error() {
    let b = json(&[
        "sor-upu",
        "sor-build",
        "--kausf",
        KAUSF,
        "--counter",
        "1",
        "--list-indication",
        "--data",
        "00f1104000",
    ]);
    let ie = b["information element"].as_str().unwrap().to_owned();
    // flip the last octet of the list
    let mut t = ie.clone();
    t.replace_range(t.len() - 2.., "01");
    let o = run(&["sor-upu", "sor-decode", "--ie", &t, "--kausf", KAUSF]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stdout).contains("FAILED"));
    for bad in ["", "0001", "00"] {
        assert_eq!(
            run(&["sor-upu", "sor-decode", "--ie", bad]).status.code(),
            Some(1),
            "{bad:?}"
        );
    }
    // an inconsistent request is refused: a list is indicated but there is none
    let o = run(&[
        "sor-upu",
        "sor-build",
        "--kausf",
        KAUSF,
        "--counter",
        "1",
        "--list-indication",
    ]);
    assert_eq!(o.status.code(), Some(1));
}

#[test]
fn upu_build_then_decode() {
    let b = json(&[
        "sor-upu",
        "upu-build",
        "--kausf",
        KAUSF,
        "--counter",
        "3",
        "--ack",
        "--reregistration",
        "--data-set",
        "1:2143",
        "--data-set",
        "3:05",
    ]);
    assert_eq!(b["UE parameters update header"], "06");
    assert_eq!(b["list"], "010002214303000105");
    let ie = b["information element"].as_str().unwrap();
    let d = json(&["sor-upu", "upu-decode", "--ie", ie, "--kausf", KAUSF]);
    assert_eq!(d["UPU-MAC-IAUSF check"], "OK");
    assert_eq!(d["re-registration requested"], "yes");
    assert_eq!(d["data set 1"], "type 1 value 2143");
    assert_eq!(d["data set 2"], "type 3 value 05");
    assert_eq!(
        d["UPU-MAC-IUE for the acknowledgement"],
        b["expected UPU-XMAC-IUE"]
    );
    let ack = format!("001101{}", b["expected UPU-XMAC-IUE"].as_str().unwrap());
    let d = json(&[
        "sor-upu",
        "upu-decode",
        "--ie",
        &ack,
        "--kausf",
        KAUSF,
        "--counter",
        "3",
    ]);
    assert_eq!(d["UPU-MAC-IUE check"], "OK");
    // --kausf without --counter cannot check an acknowledgement
    assert_eq!(
        run(&["sor-upu", "upu-decode", "--ie", &ack, "--kausf", KAUSF])
            .status
            .code(),
        Some(1)
    );
    assert_eq!(
        run(&[
            "sor-upu",
            "upu-build",
            "--kausf",
            KAUSF,
            "--counter",
            "1",
            "--data-set",
            "x"
        ])
        .status
        .code(),
        Some(1)
    );
}

#[test]
fn sor_decode_shows_the_plmn_list_and_the_additional_parameters() {
    // list length 5, one PLMN (001/01, E-UTRAN), octet o = SI | SSCMI, SOR-CMCI with one "match all" rule
    let b = json(&[
        "sor-upu",
        "sor-build",
        "--kausf",
        KAUSF,
        "--counter",
        "1",
        "--list-indication",
        "--additional-parameters",
        "--data",
        "0500f11040000300040002 21ff".replace(' ', "").as_str(),
        "--iei",
        "73",
    ]);
    let ie = b["information element"].as_str().unwrap();
    let d = json(&["sor-upu", "sor-decode", "--ie", ie, "--iei", "73"]);
    assert_eq!(d["PLMN ID and access technology 1"], "00f110 4000");
    assert_eq!(d["store SOR-CMCI in the ME"], "yes");
    let rule = d["SOR-CMCI rule 1"].as_str().unwrap();
    assert!(
        rule.contains("match all") && rule.contains("0x21"),
        "{rule}"
    );
    assert!(d["SOR-SNPN-SI"].as_str().unwrap().contains("no change"));

    // a cut-off field is reported, the MAC check is still possible
    let b = json(&[
        "sor-upu",
        "sor-build",
        "--kausf",
        KAUSF,
        "--counter",
        "1",
        "--additional-parameters",
        "--data",
        "010009",
        "--iei",
        "73",
    ]);
    let ie = b["information element"].as_str().unwrap();
    let d = json(&[
        "sor-upu",
        "sor-decode",
        "--ie",
        ie,
        "--iei",
        "73",
        "--kausf",
        KAUSF,
    ]);
    assert!(
        d["additional parameters"]
            .as_str()
            .unwrap()
            .contains("not decoded")
    );
    assert_eq!(d["SoR-MAC-IAUSF check"], "OK");
}
