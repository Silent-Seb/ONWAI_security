//! Milenage against the test data of TS 35.207 and TS 35.208 (`vectors/milenage.json`, extracted by
//! `tools/extract_milenage_vectors.py`), plus the intermediate values printed in TS 35.207 clause 4.3 for test set 1.

use sec_aka::milenage::{Milenage, Opc, derive_opc};
use sec_core::{Key128, Rand, hex};
use serde_json::Value;

fn field<const N: usize>(c: &Value, name: &str) -> [u8; N] {
    hex::decode_array::<N>(
        c[name].as_str().unwrap_or_else(|| panic!("field {name}")),
        "vector field",
    )
    .unwrap()
}

fn cases() -> Vec<Value> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/milenage.json");
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    doc["cases"].as_array().unwrap().clone()
}

#[test]
fn every_spec_test_set_matches() {
    let cases = cases();
    assert!(cases.len() >= 20, "the vector file lost test sets");
    for c in &cases {
        let name = c["name"].as_str().unwrap();
        let k = Key128::new(field(c, "k"));
        let op = Key128::new(field(c, "op"));
        let rand = Rand(field(c, "rand"));
        let sqn = field::<6>(c, "sqn");
        let amf = field::<2>(c, "amf");

        let opc = derive_opc(&k, &op);
        assert_eq!(opc.expose(), &field::<16>(c, "opc"), "OPc of {name}");

        for m in [Milenage::new(&k, &opc), Milenage::from_op(&k, &op)] {
            assert_eq!(m.f1(&rand, &sqn, &amf), field::<8>(c, "f1"), "f1 of {name}");
            assert_eq!(
                m.f1_star(&rand, &sqn, &amf),
                field::<8>(c, "f1_star"),
                "f1* of {name}"
            );
            let r = m.f2345(&rand);
            assert_eq!(r.res.as_bytes(), field::<8>(c, "f2"), "f2 of {name}");
            assert_eq!(r.ck.expose(), &field::<16>(c, "f3"), "f3 of {name}");
            assert_eq!(r.ik.expose(), &field::<16>(c, "f4"), "f4 of {name}");
            assert_eq!(r.ak, field::<6>(c, "f5"), "f5 of {name}");
            assert_eq!(m.f5_star(&rand), field::<6>(c, "f5_star"), "f5* of {name}");
        }
    }
}

#[test]
fn intermediate_values_of_ts_35_207_clause_4_3_set_1() {
    // K, RAND, SQN, AMF, OP and the intermediate values are copied from the table of TS 35.207 clause 4.3 (Test Set 1).
    let k = Key128::from_hex("465b5ce8b199b49faa5f0a2ee238a6bc", "K").unwrap();
    let op = Key128::from_hex("cdc202d5123e20f62b6d676ac72cb318", "OP").unwrap();
    let rand = Rand::from_hex("23553cbe9637a89d218ae64dae47bf35").unwrap();
    let m = Milenage::from_op(&k, &op);
    assert_eq!(m.opc().to_hex(), "cd63cb71954a9f4e48a5994e37a02baf");
    let t = m.trace(&rand, &[0xff, 0x9b, 0xb4, 0xd0, 0xb6, 0x07], &[0xb9, 0xb9]);
    assert_eq!(hex::encode(&t.in1), "ff9bb4d0b607b9b9ff9bb4d0b607b9b9"); // "SQN,AMF expanded to 128 bits"
    assert_eq!(hex::encode(&t.temp), "9e2980c59739da67b136355e3cede6a2"); // "Value after 1st encryption"
    // "Output of 2nd encryption" is E[..]K before the final ⊕ OPc; OUT1 = that ⊕ OPc, and f1 ‖ f1* = OUT1.
    let second: [u8; 16] =
        hex::decode_array("87fc31b2c19530fd496a36d0f3485a46", "2nd encryption").unwrap();
    let expected_out1: [u8; 16] = core::array::from_fn(|i| second[i] ^ m.opc().expose()[i]);
    assert_eq!(t.out[0], expected_out1);
    assert_eq!(hex::encode(&t.out[0]), "4a9ffac354dfafb301cfaf9ec4e871e9"); // "Value of f1" ‖ "Value of f1*"
}

#[test]
fn sensitivity_and_redaction() {
    let k = Key128::new([0x11; 16]);
    let opc = Opc::new([0x22; 16]);
    let m = Milenage::new(&k, &opc);
    let rand = Rand([0x33; 16]);
    let (sqn, amf) = ([0, 0, 0, 0, 0, 1], [0x80, 0x00]);
    let base = m.f1(&rand, &sqn, &amf);
    // every input of f1 matters
    assert_ne!(base, m.f1(&Rand([0x34; 16]), &sqn, &amf));
    assert_ne!(base, m.f1(&rand, &[0, 0, 0, 0, 0, 2], &amf));
    assert_ne!(base, m.f1(&rand, &sqn, &[0x80, 0x01]));
    assert_ne!(
        base,
        Milenage::new(&Key128::new([0x12; 16]), &opc).f1(&rand, &sqn, &amf)
    );
    assert_ne!(
        base,
        Milenage::new(&k, &Opc::new([0x23; 16])).f1(&rand, &sqn, &amf)
    );
    // f1 and f1* are the two halves of OUT1, so they differ
    assert_ne!(base, m.f1_star(&rand, &sqn, &amf));
    // nothing secret in Debug output
    assert_eq!(format!("{m:?}"), "Milenage(****)");
    assert_eq!(format!("{opc:?}"), "Opc(****)");
    assert_eq!(format!("{:?}", m.trace(&rand, &sqn, &amf)), "Trace(****)");
    assert_eq!(format!("{:?}", m.f2345(&rand)), "F2345(****)");
}
