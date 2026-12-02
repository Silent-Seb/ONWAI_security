//! `onwai-sec akma …` against the independent oracle (vectors/akma.json).

use std::process::{Command, Output};

use serde_json::Value;

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_onwai-sec"))
        .args(args)
        .output()
        .unwrap()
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

fn st(c: &Value, k: &str) -> String {
    c[k].as_str().unwrap().to_owned()
}

#[test]
fn anchor_kaf_and_akid_match_the_oracle() {
    let path = format!("{}/../../vectors/akma.json", env!("CARGO_MANIFEST_DIR"));
    let d: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    for c in d["cases"].as_array().unwrap().iter().step_by(3) {
        let a = json(&[
            "akma",
            "anchor",
            "--kausf",
            &st(c, "kausf"),
            "--supi",
            &st(c, "supi"),
            "--rid",
            &st(c, "rid"),
            "--hplmn",
            &st(c, "hplmn"),
        ]);
        assert_eq!(a["KAKMA"], c["kakma"]);
        assert_eq!(a["A-TID"], c["a_tid"]);
        assert_eq!(a["A-KID (CBOR)"], c["a_kid_cbor"]);
        let k = json(&[
            "akma",
            "kaf",
            "--kakma",
            &st(c, "kakma"),
            "--fqdn",
            &st(c, "fqdn"),
            "--ua",
            &st(c, "ua"),
        ]);
        assert_eq!(k["KAF"], c["kaf"]);
        assert_eq!(k["AF_ID"], c["af_id"]);
        let id = json(&["akma", "akid", "--cbor", &st(c, "a_kid_cbor")]);
        assert_eq!(id["RID"], c["rid"]);
        assert_eq!(id["A-TID"], c["a_tid"]);
        assert_eq!(id["home network identifier"], c["hplmn"]);
    }
    // explain shows the KDF strings; bad input is an error
    let t = String::from_utf8(
        run(&[
            "--explain",
            "akma",
            "anchor",
            "--kausf",
            &"01".repeat(32),
            "--supi",
            "001010000000001",
        ])
        .stdout,
    )
    .unwrap();
    assert!(
        t.contains("80414b4d41") && t.contains("81412d544944"),
        "{t}"
    );
    assert_eq!(
        run(&["akma", "akid", "--cbor", "8301"]).status.code(),
        Some(1)
    );
    assert_eq!(
        run(&[
            "akma",
            "kaf",
            "--kakma",
            &"01".repeat(32),
            "--fqdn",
            "x",
            "--ua",
            "nonsense"
        ])
        .status
        .code(),
        Some(1)
    );
}
