//! AKMA against the independent oracle (vectors/akma.json) and the rules of TS 33.535 clause 6.

use sec_5gs::{
    Error, Supi,
    akma::{
        AKid, ATid, Aanf, UaProtocol, a_tid, a_tid_input, af_id, derive_anchor, kaf, kaf_input,
        kakma, kakma_input,
    },
    keys::Kausf,
};
use sec_core::hex;
use serde_json::Value;

fn doc() -> Value {
    let path = format!("{}/../../vectors/akma.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("{k} in {v}"))
}

#[test]
fn derivations_match_the_oracle_including_the_strings() {
    let d = doc();
    let cases = d["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 30);
    for c in cases {
        let kausf = Kausf::from_hex(s(c, "kausf")).unwrap();
        let supi = Supi::parse(s(c, "supi")).unwrap();
        assert_eq!(
            hex::encode(&kakma_input(&supi).s().unwrap()),
            s(c, "s_kakma")
        );
        assert_eq!(kakma(&kausf, &supi).to_hex(), s(c, "kakma"));
        assert_eq!(
            hex::encode(&a_tid_input(&supi).s().unwrap()),
            s(c, "s_atid")
        );
        assert_eq!(a_tid(&kausf, &supi).to_hex(), s(c, "a_tid"));
        let ua = UaProtocol::parse(s(c, "ua")).unwrap();
        assert_eq!(hex::encode(&ua.0), s(c, "ua_octets"));
        let afid = af_id(s(c, "fqdn"), ua);
        assert_eq!(hex::encode(&afid), s(c, "af_id"));
        assert_eq!(hex::encode(&kaf_input(&afid).s().unwrap()), s(c, "s_kaf"));
        let m = derive_anchor(&kausf, &supi, s(c, "rid"), s(c, "hplmn"));
        assert_eq!(kaf(&m.kakma, &afid).to_hex(), s(c, "kaf"));
        assert_eq!(hex::encode(&m.a_kid.to_cbor()), s(c, "a_kid_cbor"));
        assert_eq!(
            AKid::from_cbor(&hex::decode(s(c, "a_kid_cbor")).unwrap()).unwrap(),
            m.a_kid
        );
    }
}

#[test]
fn cbor_length_heads_and_parsing_rules() {
    for c in doc()["cbor"].as_array().unwrap() {
        let k = AKid {
            rid: s(c, "rid").into(),
            a_tid: ATid::from_hex(s(c, "a_tid")).unwrap(),
            hplmn_id: s(c, "hplmn").into(),
        };
        assert_eq!(
            hex::encode(&k.to_cbor()),
            s(c, "cbor"),
            "rid of {} octets",
            k.rid.len()
        );
        assert_eq!(AKid::from_cbor(&k.to_cbor()).unwrap(), k);
    }
    let good = AKid {
        rid: "12".into(),
        a_tid: ATid([7; 32]),
        hplmn_id: "x".into(),
    }
    .to_cbor();
    // truncation anywhere, trailing octets, wrong array size, wrong item types, a 31-octet A-TID
    for n in 0..good.len() {
        assert!(AKid::from_cbor(&good[..n]).is_err(), "truncated to {n}");
    }
    let mut extra = good.clone();
    extra.push(0);
    assert!(AKid::from_cbor(&extra).is_err());
    let mut four = good.clone();
    four[0] = 0x84;
    assert!(AKid::from_cbor(&four).is_err());
    let mut swapped = good.clone();
    swapped[1] = 0x42; // the first item as a byte string instead of text
    assert!(AKid::from_cbor(&swapped).is_err());
    let short = [
        vec![0x83, 0x61, b'a', 0x58, 31],
        vec![0; 31],
        vec![0x61, b'b'],
    ]
    .concat();
    assert!(matches!(AKid::from_cbor(&short), Err(Error::Malformed(_))));
    assert!(
        AKid::from_cbor(&[0x83, 0x61, 0xFF, 0x58, 32]).is_err(),
        "truncated and not UTF-8"
    );
    // indefinite lengths are not what Annex D.3.5 asks for
    assert!(AKid::from_cbor(&[0x9F, 0xFF]).is_err());
}

#[test]
fn ue_aausf_and_aanf_agree_and_a_new_authentication_replaces_the_context() {
    let supi = Supi::parse("001010000000001").unwrap();
    let kausf1 = Kausf::new([1; 32]);
    let ausf_side = derive_anchor(&kausf1, &supi, "678", "mnc001.mcc001");
    let ue_side = derive_anchor(&kausf1, &supi, "678", "mnc001.mcc001");
    assert_eq!(ausf_side.kakma, ue_side.kakma);
    assert_eq!(ausf_side.a_kid, ue_side.a_kid);

    let mut aanf = Aanf::new();
    assert!(aanf.is_empty());
    aanf.register(&supi, &ausf_side);
    let afid = af_id("af.example.com", UaProtocol::TLS13_SHARED_KEY);
    let (kaf_net, owner) = aanf
        .application_key(&ue_side.a_kid, &afid)
        .expect("the A-KID is known");
    assert_eq!(owner, "001010000000001");
    assert_eq!(
        kaf_net,
        kaf(&ue_side.kakma, &afid),
        "the UE derives the same KAF"
    );
    // another AF or another Ua* protocol gets another key
    let other_af = af_id("other.example.com", UaProtocol::TLS13_SHARED_KEY);
    assert_ne!(
        aanf.application_key(&ue_side.a_kid, &other_af).unwrap().0,
        kaf_net
    );
    let other_ua = af_id("af.example.com", UaProtocol::OSCORE);
    assert_ne!(
        aanf.application_key(&ue_side.a_kid, &other_ua).unwrap().0,
        kaf_net
    );

    // a new primary authentication: new KAUSF, new KAKMA and A-KID; the old A-KID is deleted at the AAnF (6.1 NOTE 1a)
    let second = derive_anchor(&Kausf::new([2; 32]), &supi, "678", "mnc001.mcc001");
    assert_ne!(second.a_kid.a_tid, ue_side.a_kid.a_tid);
    aanf.register(&supi, &second);
    assert_eq!(aanf.len(), 1);
    assert!(
        aanf.application_key(&ue_side.a_kid, &afid).is_none(),
        "the old A-KID no longer works"
    );
    assert!(aanf.application_key(&second.a_kid, &afid).is_some());
    // the AAnF holds one context per SUPI; removing it deletes the A-KID as well
    let other_supi = Supi::parse("001010000000002").unwrap();
    aanf.register(&other_supi, &derive_anchor(&kausf1, &other_supi, "1", "h"));
    assert_eq!(aanf.len(), 2);
    assert!(aanf.remove(&supi));
    assert!(!aanf.remove(&supi));
    assert!(aanf.application_key(&second.a_kid, &afid).is_none());
}

#[test]
fn identity_and_key_separation() {
    let kausf = Kausf::new([9; 32]);
    let a = Supi::parse("001010000000001").unwrap();
    let b = Supi::parse("001010000000002").unwrap();
    assert_ne!(kakma(&kausf, &a), kakma(&kausf, &b));
    assert_ne!(a_tid(&kausf, &a), a_tid(&kausf, &b));
    // KAKMA and the A-TID use different FC and P0, so the same KAUSF and SUPI give unrelated values
    assert_ne!(kakma(&kausf, &a).expose(), a_tid(&kausf, &a).as_bytes());
    // the Ua* identifier forms
    assert_eq!(
        UaProtocol::parse("tls12:C02B").unwrap().0,
        [1, 0, 1, 0xC0, 0x2B]
    );
    assert_eq!(
        UaProtocol::parse("0100000007").unwrap(),
        UaProtocol::TLS13_SHARED_KEY
    );
    assert_eq!(UaProtocol::parse("default").unwrap(), UaProtocol::DEFAULT);
    assert!(UaProtocol::parse("tls12:C0").is_err());
    assert!(UaProtocol::parse("zz").is_err());
    // keys do not print
    assert_eq!(format!("{:?}", kakma(&kausf, &a)), "Kakma(****)");
}
