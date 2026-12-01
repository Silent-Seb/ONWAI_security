//! AuC ↔ USIM flows: vector generation, verification, failures, re-synchronisation. The AUTN and AUTS layouts are checked against the
//! Milenage test sets of TS 35.208 (f1, f5, f5* values taken from the specification, combined by hand here).

use sec_aka::{
    AkaAlgorithm,
    auc::{Auc, ResyncError},
    autn::{Auts, parse_autn, separation_bit, with_separation_bit},
    milenage::{Milenage, derive_opc},
    sqn::{ArraySqnPolicy, SqnGenerator, SqnLayout, SqnPolicy, sqn_to_u64, u64_to_sqn},
    tuak::{Top, Tuak, TuakConfig},
    usim::{AmfPolicy, AuthFailure, Usim},
};
use sec_core::{Autn, Key128, Rand, hex};
use serde_json::Value;

fn cases() -> Vec<Value> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/milenage.json");
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    doc["cases"].as_array().unwrap().clone()
}

fn f<const N: usize>(c: &Value, n: &str) -> [u8; N] {
    hex::decode_array::<N>(c[n].as_str().unwrap(), "field").unwrap()
}

fn xor6(a: [u8; 6], b: [u8; 6]) -> [u8; 6] {
    core::array::from_fn(|i| a[i] ^ b[i])
}

fn any_sqn_policy() -> ArraySqnPolicy {
    // the spec's test SQNs are far apart, so switch the wrap-around protection off
    ArraySqnPolicy::new(SqnLayout::PROFILE, u64::MAX, None).unwrap()
}

#[test]
fn autn_and_auts_built_from_the_spec_values() {
    for c in cases() {
        let name = c["name"].as_str().unwrap();
        let milenage = Milenage::new(
            &Key128::new(f(&c, "k")),
            &derive_opc(&Key128::new(f(&c, "k")), &Key128::new(f(&c, "op"))),
        );
        let (rand, sqn, amf) = (Rand(f(&c, "rand")), f::<6>(&c, "sqn"), f::<2>(&c, "amf"));

        // AUTN = (SQN ⊕ f5) ‖ AMF ‖ f1, from the specification's f1 and f5
        let auc = Auc::new(milenage);
        let q = auc.generate(&rand, &sqn, &amf);
        let mut expected = Vec::new();
        expected.extend_from_slice(&xor6(sqn, f(&c, "f5")));
        expected.extend_from_slice(&amf);
        expected.extend_from_slice(&f::<8>(&c, "f1"));
        assert_eq!(
            q.autn.as_bytes().as_slice(),
            expected.as_slice(),
            "AUTN of {name}"
        );
        assert_eq!(q.xres.as_bytes(), f::<8>(&c, "f2"), "XRES of {name}");
        assert_eq!(
            (q.ck.expose(), q.ik.expose()),
            (&f(&c, "f3"), &f(&c, "f4")),
            "{name}"
        );

        // the USIM accepts it (a fresh state, no wrap-around limit) and returns the same RES/CK/IK
        let milenage = Milenage::new(
            &Key128::new(f(&c, "k")),
            &derive_opc(&Key128::new(f(&c, "k")), &Key128::new(f(&c, "op"))),
        );
        let mut usim = Usim::new(milenage, any_sqn_policy(), AmfPolicy::Ignore);
        let ok = usim
            .authenticate(&rand, &q.autn)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!((ok.res, ok.sqn), (q.xres.clone(), sqn), "{name}");
        assert_eq!(ok.ck.expose(), q.ck.expose());

        // AUTS = (SQNMS ⊕ f5*) ‖ f1*(…, AMF 0): the first half is checkable against the spec's f5*
        let auts = usim.auts(&rand);
        assert_eq!(
            auts.conc_sqn_ms(),
            xor6(sqn, f(&c, "f5_star")),
            "Conc(SQNMS) of {name}"
        );
        assert_eq!(auc.resync(&rand, &auts), Ok(sqn), "resync of {name}");

        // the separation bit decides under the strict policy
        let strict_ok = separation_bit(&amf);
        let milenage = Milenage::new(
            &Key128::new(f(&c, "k")),
            &derive_opc(&Key128::new(f(&c, "k")), &Key128::new(f(&c, "op"))),
        );
        let r = Usim::new(milenage, any_sqn_policy(), AmfPolicy::RequireSeparationBit)
            .authenticate(&rand, &q.autn);
        assert_eq!(r.is_ok(), strict_ok, "{name}");
        if !strict_ok {
            assert_eq!(r.unwrap_err(), AuthFailure::SeparationBitNotSet);
        }
    }
}

struct World {
    auc: Auc<Milenage>,
    usim: Usim<Milenage, ArraySqnPolicy>,
    gen_: SqnGenerator,
}

fn world() -> World {
    let k = Key128::from_hex("465b5ce8b199b49faa5f0a2ee238a6bc", "K").unwrap();
    let opc = derive_opc(
        &k,
        &Key128::from_hex("cdc202d5123e20f62b6d676ac72cb318", "OP").unwrap(),
    );
    World {
        auc: Auc::new(Milenage::new(&k, &opc)),
        usim: Usim::new(
            Milenage::new(&k, &opc),
            ArraySqnPolicy::profile(),
            AmfPolicy::RequireSeparationBit,
        ),
        gen_: SqnGenerator::new(SqnLayout::PROFILE).unwrap(),
    }
}

const RAND: Rand = Rand([0x42; 16]);
const AMF: [u8; 2] = [0x80, 0x00];

#[test]
fn normal_run_and_replay() {
    let mut w = world();
    let sqn = w.gen_.next_sqn().unwrap();
    let q = w.auc.generate(&RAND, &sqn, &AMF);
    let ok = w.usim.authenticate(&RAND, &q.autn).unwrap();
    assert_eq!(ok.res, q.xres);
    assert_eq!(ok.sqn_xor_ak, parse_autn(&q.autn).sqn_xor_ak);
    // the same vector again is a replay: synchronisation failure, state untouched
    let before = w.usim.sqn_policy().clone();
    let err = w.usim.authenticate(&RAND, &q.autn).unwrap_err();
    assert!(matches!(err, AuthFailure::SyncFailure(_)));
    assert_eq!(*w.usim.sqn_policy(), before);
}

#[test]
fn mac_and_separation_failures() {
    let mut w = world();
    let q = w.auc.generate(&RAND, &w.gen_.next_sqn().unwrap(), &AMF);
    // any flipped bit of AUTN (except those only seen by the separation check) is a MAC failure
    for bit in 0..128 {
        if bit == 48 {
            continue; // AMF bit 0, the separation bit: a different failure, see below
        }
        let mut a = *q.autn.as_bytes();
        a[bit / 8] ^= 0x80 >> (bit % 8);
        assert!(
            matches!(
                w.usim.authenticate(&RAND, &Autn(a)),
                Err(AuthFailure::MacFailure)
            ),
            "bit {bit}"
        );
    }
    // a different RAND
    assert!(matches!(
        w.usim.authenticate(&Rand([0x43; 16]), &q.autn),
        Err(AuthFailure::MacFailure)
    ));
    // cleared separation bit under the strict policy is reported first
    let mut a = parse_autn(&q.autn);
    a.amf = with_separation_bit(&a.amf, false);
    let mut raw = *q.autn.as_bytes();
    raw[6..8].copy_from_slice(&a.amf);
    assert!(matches!(
        w.usim.authenticate(&RAND, &Autn(raw)),
        Err(AuthFailure::SeparationBitNotSet)
    ));
    // the failed attempts did not use up the sequence number
    assert!(w.usim.authenticate(&RAND, &q.autn).is_ok());
}

#[test]
fn resynchronisation_end_to_end() {
    let mut w = world();
    // the USIM has seen SEQ 1000; the AuC counter is far behind (e.g. restored from a backup)
    let hi = SqnLayout::PROFILE.join(1000, 3);
    // the USIM state is only changed by successful runs, so advance it with one
    let mut ahead = SqnGenerator::from_sqn(SqnLayout::PROFILE, hi - 1).unwrap();
    let q = w.auc.generate(&RAND, &ahead.next_sqn().unwrap(), &AMF);
    w.usim.authenticate(&RAND, &q.autn).unwrap();

    // SEQ 1 with the index (3) the USIM already used for SEQ 1000: not above the array entry, so stale
    // (with another index the array scheme would accept it as an out-of-order vector)
    let stale_sqn = u64_to_sqn(SqnLayout::PROFILE.join(1, 3)).unwrap();
    let stale = w.auc.generate(&RAND, &stale_sqn, &AMF);
    let Err(AuthFailure::SyncFailure(auts)) = w.usim.authenticate(&RAND, &stale.autn) else {
        panic!("expected a synchronisation failure")
    };
    // the AuC verifies AUTS, learns SQNMS and resets its counter
    let sqn_ms = w.auc.resync(&RAND, &auts).unwrap();
    assert_eq!(sqn_to_u64(&sqn_ms), w.usim.sqn_policy().sqn_ms());
    w.gen_.reset_to(sqn_to_u64(&sqn_ms)).unwrap();
    // the next vector is accepted
    let rand2 = Rand([0x77; 16]);
    let fresh = w.auc.generate(&rand2, &w.gen_.next_sqn().unwrap(), &AMF);
    assert!(w.usim.authenticate(&rand2, &fresh.autn).is_ok());
}

#[test]
fn bad_auts_is_rejected() {
    let mut w = world();
    let q = w.auc.generate(&RAND, &w.gen_.next_sqn().unwrap(), &AMF);
    w.usim.authenticate(&RAND, &q.autn).unwrap();
    let auts = w.usim.auts(&RAND);
    assert!(w.auc.resync(&RAND, &auts).is_ok());
    for bit in 0..112 {
        let mut a = auts.0;
        a[bit / 8] ^= 0x80 >> (bit % 8);
        assert_eq!(
            w.auc.resync(&RAND, &Auts(a)),
            Err(ResyncError::MacFailure),
            "bit {bit}"
        );
    }
    // an AUTS made for another RAND does not verify
    assert_eq!(
        w.auc.resync(&Rand([1; 16]), &auts),
        Err(ResyncError::MacFailure)
    );
}

#[test]
fn tuak_works_in_the_same_flows() {
    let k = [0x5A; 16];
    let top = Top::new([0xA5; 32]);
    let make = || {
        Tuak::from_top(&k, &top, TuakConfig::AKA)
            .unwrap()
            .into_aka()
            .unwrap()
    };
    let auc = Auc::new(make());
    let mut usim = Usim::new(
        make(),
        ArraySqnPolicy::profile(),
        AmfPolicy::RequireSeparationBit,
    );
    let mut g = SqnGenerator::new(SqnLayout::PROFILE).unwrap();
    let q = auc.generate(&RAND, &g.next_sqn().unwrap(), &AMF);
    let ok = usim.authenticate(&RAND, &q.autn).unwrap();
    assert_eq!(ok.res, q.xres);
    assert_eq!(ok.ck, q.ck);
    // replay → AUTS → resync
    let Err(AuthFailure::SyncFailure(auts)) = usim.authenticate(&RAND, &q.autn) else {
        panic!("expected sync failure")
    };
    assert_eq!(
        sqn_to_u64(&auc.resync(&RAND, &auts).unwrap()),
        usim.sqn_policy().sqn_ms()
    );
    // Milenage and TUAK with the same K give different vectors
    let m = Milenage::new(
        &Key128::new(k),
        &derive_opc(&Key128::new(k), &Key128::new([0xA5; 16])),
    );
    assert_ne!(m.f1(&RAND, &[0; 6], &AMF), make().f1(&RAND, &[0; 6], &AMF));
}

#[test]
fn debug_output_hides_secrets() {
    let w = world();
    let q = w.auc.generate(&RAND, &[0, 0, 0, 0, 0, 1], &AMF);
    let s = format!("{q:?} {:?}", w.usim);
    assert!(s.contains("****"));
    assert!(!s.contains(&q.ck.to_hex()));
}
