//! SUCI end to end: the specification data of TS 33.501 C.4 (vectors/suci_spec.json) and the independent oracle
//! (vectors/suci.json, tools/gen_suci_vectors.py) through conceal, every encoding, parse and deconceal; plus the negative cases.

use sec_core::{Plmn, hex, rng::DeterministicRng, rng::OsRng};
use sec_suci::{
    Error, HomeNetwork, HomeNetworkKey, PrivateKey, RoutingIndicator, Scheme, Subscriber, Suci,
    SupiType, conceal, conceal_with_ephemeral, deconceal,
};
use serde_json::Value;

fn load(file: &str) -> Vec<Value> {
    let path = format!("{}/../../vectors/{file}", env!("CARGO_MANIFEST_DIR"));
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    doc["cases"].as_array().unwrap().clone()
}

fn s<'a>(c: &'a Value, k: &str) -> &'a str {
    c[k].as_str()
        .unwrap_or_else(|| panic!("{k} missing in {c}"))
}

fn h(c: &Value, k: &str) -> Vec<u8> {
    hex::decode(s(c, k)).unwrap()
}

fn key32(c: &Value, k: &str) -> PrivateKey {
    PrivateKey::new(h(c, k).try_into().unwrap())
}

fn subscriber(c: &Value) -> Subscriber {
    if c["supi_type"] == 0 {
        Subscriber::imsi(Plmn::new(s(c, "mcc"), s(c, "mnc")).unwrap(), s(c, "msin")).unwrap()
    } else {
        Subscriber::nai(s(c, "username"), s(c, "realm")).unwrap()
    }
}

fn scheme(c: &Value) -> Scheme {
    match s(c, "scheme") {
        "null" => Scheme::Null,
        "A" => Scheme::ProfileA,
        "B" => Scheme::ProfileB,
        o => panic!("{o}"),
    }
}

/// Runs one case through everything; `check_text` is false for the spec data, which has no complete SUCI strings.
fn run(c: &Value, ri: &str, key_id: u8) -> Suci {
    let sub = subscriber(c);
    let sch = scheme(c);
    let hn = c.get("hn_public").map(|_| HomeNetworkKey {
        id: key_id,
        public: h(c, "hn_public"),
    });
    let eph = c.get("eph_private").map(|_| key32(c, "eph_private"));
    let out = conceal_with_ephemeral(
        &sub,
        sch,
        &RoutingIndicator::new(ri).unwrap(),
        hn.as_ref(),
        eph.as_ref(),
    )
    .unwrap_or_else(|e| panic!("{}: {e}", s(c, "ref_or_name")));
    assert_eq!(
        out.suci.scheme_output,
        h(c, "scheme_output"),
        "{}",
        s(c, "ref_or_name")
    );
    assert_eq!(h(c, "scheme_input"), sub.scheme_input());
    if let Some(e) = &out.encrypted {
        assert_eq!(e.derived.shared.expose().as_slice(), h(c, "shared"));
        assert_eq!(e.derived.enc_key.expose().as_slice(), h(c, "enc_key"));
        assert_eq!(e.derived.mac_key.expose().as_slice(), h(c, "mac_key"));
        assert_eq!(e.ciphertext, h(c, "ciphertext"));
        assert_eq!(e.mac.as_slice(), h(c, "mac"));
    }
    // the home network gets the subscriber back
    let hp = c.get("hn_private").map(|_| key32(c, "hn_private"));
    assert_eq!(
        deconceal(&out.suci, hp.as_ref()).unwrap(),
        sub,
        "{}",
        s(c, "ref_or_name")
    );
    out.suci
}

#[test]
fn spec_c4_sets_give_the_listed_scheme_outputs() {
    let mut n = 0;
    for mut c in load("suci_spec.json") {
        c["ref_or_name"] = c["ref"].clone();
        let suci = run(&c, "0", if c["scheme"] == "null" { 0 } else { 1 });
        if c["supi_type"] == 1 {
            // C.4.2.2 / C.4.3.2 / C.4.4.2 print the scheme output as a NAI field
            let nai = suci.to_nai().unwrap();
            let field = nai
                .split_once("hnkey1.")
                .or_else(|| nai.split_once("schid0."))
                .unwrap()
                .1;
            let field = field.split('@').next().unwrap();
            assert!(
                field.eq_ignore_ascii_case(s(&c, "scheme_output_text")),
                "{}: {field}",
                s(&c, "ref")
            );
        }
        n += 1;
    }
    assert_eq!(n, 6);
}

#[test]
fn oracle_cases_agree_in_every_encoding() {
    let cases = load("suci.json");
    assert!(cases.len() >= 40);
    for mut c in cases {
        c["ref_or_name"] = c["name"].clone();
        let name = s(&c, "name").to_owned();
        let suci = run(&c, s(&c, "ri"), c["hn_key_id"].as_u64().unwrap() as u8);
        assert_eq!(
            suci.to_mobile_identity(),
            h(&c, "mobile_identity"),
            "{name} binary"
        );
        assert_eq!(suci.to_nai().unwrap(), s(&c, "nai"), "{name} NAI");
        if c["supi_type"] == 0 {
            assert_eq!(suci.to_sbi_string().unwrap(), s(&c, "sbi"), "{name} SBI");
            assert_eq!(
                s(&c, "sbi").parse::<Suci>().unwrap(),
                suci,
                "{name} parse SBI"
            );
            assert_eq!(suci.to_string(), s(&c, "sbi"));
        } else {
            assert!(suci.to_sbi_string().is_err());
        }
        // every encoding parses back to the same SUCI (the NAI form keeps a 3-digit MNC, so compare it by re-encoding)
        assert_eq!(
            Suci::from_mobile_identity(&h(&c, "mobile_identity")).unwrap(),
            suci,
            "{name} parse binary"
        );
        let lv = suci.to_lv_e().unwrap();
        assert_eq!(&lv[2..], &h(&c, "mobile_identity")[..]);
        assert_eq!(Suci::from_lv_e(&lv).unwrap(), suci);
        let from_nai: Suci = s(&c, "nai").parse().unwrap();
        if c["supi_type"] == 0 {
            // the realm pads the MNC to 3 digits; with the real MNC length the whole SUPI comes back
            let mnc_len = c["mnc"].as_str().unwrap().len();
            let exact = Suci::from_nai_with_mnc_len(s(&c, "nai"), Some(mnc_len)).unwrap();
            assert_eq!(exact, suci, "{name} NAI with MNC length");
        }
        assert_eq!(
            from_nai.to_nai().unwrap(),
            s(&c, "nai"),
            "{name} NAI round trip"
        );
        assert_eq!(from_nai.scheme_output, suci.scheme_output);
        assert_eq!(from_nai.scheme, suci.scheme);
        assert_eq!(from_nai.hn_key_id, suci.hn_key_id);
    }
}

fn imsi_sub() -> Subscriber {
    Subscriber::imsi(Plmn::new("001", "01").unwrap(), "0123456789").unwrap()
}

fn hn_pair(profile: Scheme, id: u8) -> (HomeNetworkKey, PrivateKey) {
    let p = profile.profile().unwrap();
    let private = sec_suci::ecies::generate_private_key(p, &mut DeterministicRng::new(b"home"));
    let public = sec_suci::ecies::public_key(p, &private).unwrap();
    (HomeNetworkKey { id, public }, private)
}

#[test]
fn random_round_trips_with_fresh_ephemeral_keys() {
    let mut rng = DeterministicRng::new(b"suci round trips");
    for sch in [Scheme::ProfileA, Scheme::ProfileB] {
        let (pubkey, private) = hn_pair(sch, 5);
        for len in 1usize..=10 {
            let msin: String = (0..len)
                .map(|i| char::from(b'0' + (i * 7 % 10) as u8))
                .collect();
            let sub = Subscriber::imsi(Plmn::new("234", "15").unwrap(), &msin).unwrap();
            let ri = RoutingIndicator::new("12").unwrap();
            let a = conceal(&sub, sch, &ri, Some(&pubkey), &mut rng).unwrap();
            let b = conceal(&sub, sch, &ri, Some(&pubkey), &mut rng).unwrap();
            assert_ne!(
                a.scheme_output, b.scheme_output,
                "fresh ephemeral key each time"
            );
            assert_eq!(
                a.scheme_output.len(),
                sch.profile().unwrap().overhead() + len.div_ceil(2)
            );
            assert_eq!(deconceal(&a, Some(&private)).unwrap(), sub);
            // through the NAS binary form and back
            let wire = Suci::from_lv_e(&a.to_lv_e().unwrap()).unwrap();
            assert_eq!(deconceal(&wire, Some(&private)).unwrap(), sub);
        }
        for user in ["x", "john.doe", "verylongusername1", &"u".repeat(200)] {
            let sub = Subscriber::nai(user, "example.com").unwrap();
            let a = conceal(
                &sub,
                sch,
                &RoutingIndicator::default(),
                Some(&pubkey),
                &mut OsRng,
            )
            .unwrap();
            assert_eq!(deconceal(&a, Some(&private)).unwrap(), sub);
            let text: Suci = a.to_nai().unwrap().parse().unwrap();
            assert_eq!(deconceal(&text, Some(&private)).unwrap(), sub);
        }
    }
}

#[test]
fn wrong_key_and_tampering_are_rejected() {
    let (pubkey, private) = hn_pair(Scheme::ProfileA, 1);
    let other = PrivateKey::new([0x24; 32]); // a valid profile B scalar as well
    let other_a = PrivateKey::new([0x42; 32]);
    let suci = conceal(
        &imsi_sub(),
        Scheme::ProfileA,
        &RoutingIndicator::default(),
        Some(&pubkey),
        &mut OsRng,
    )
    .unwrap();
    assert_eq!(deconceal(&suci, Some(&other_a)), Err(Error::MacMismatch));
    assert!(deconceal(&suci, Some(&other)).is_err());
    assert!(matches!(
        deconceal(&suci, None),
        Err(Error::InvalidInput(_))
    ));
    for i in 0..suci.scheme_output.len() {
        let mut t = suci.clone();
        t.scheme_output[i] ^= 0x01;
        assert!(deconceal(&t, Some(&private)).is_err(), "byte {i}");
    }
    // the clear fields are not authenticated by the scheme (SharedInfo2 is empty): changing them still deconceals
    let mut moved = suci.clone();
    moved.routing_indicator = RoutingIndicator::new("9").unwrap();
    assert_eq!(deconceal(&moved, Some(&private)).unwrap(), imsi_sub());
}

#[test]
fn null_scheme_needs_no_key_and_protects_nothing() {
    let sub = imsi_sub();
    let suci = conceal(
        &sub,
        Scheme::Null,
        &RoutingIndicator::default(),
        None,
        &mut OsRng,
    )
    .unwrap();
    assert_eq!(suci.scheme_output, [0x10, 0x32, 0x54, 0x76, 0x98]);
    assert_eq!(
        suci.to_sbi_string().unwrap(),
        "suci-0-001-01-0-0-0-0123456789"
    );
    assert_eq!(suci.null_subscriber().unwrap(), sub);
    assert_eq!(deconceal(&suci, None).unwrap(), sub);
    assert!(suci.is_null_scheme());
}

#[test]
fn constructor_rules() {
    let plmn = Plmn::new("001", "01").unwrap();
    let ok = |scheme, id, ty, hn: HomeNetwork| {
        Suci::new(ty, hn, RoutingIndicator::default(), scheme, id, vec![1])
    };
    assert!(ok(Scheme::Null, 0, SupiType::Imsi, HomeNetwork::Plmn(plmn)).is_ok());
    assert!(ok(Scheme::Null, 1, SupiType::Imsi, HomeNetwork::Plmn(plmn)).is_err());
    assert!(
        ok(
            Scheme::ProfileA,
            255,
            SupiType::Imsi,
            HomeNetwork::Plmn(plmn)
        )
        .is_err()
    );
    assert!(ok(Scheme::ProfileA, 1, SupiType::Nai, HomeNetwork::Plmn(plmn)).is_err());
    assert!(
        ok(
            Scheme::ProfileA,
            1,
            SupiType::Imsi,
            HomeNetwork::Realm("x".into())
        )
        .is_err()
    );
    assert!(RoutingIndicator::new("").is_err());
    assert!(RoutingIndicator::new("12345").is_err());
    assert!(RoutingIndicator::new("12a").is_err());
    assert!(Scheme::from_id(3).is_err());
    assert!(Scheme::from_id(0xB).is_err());
    assert_eq!(Scheme::from_id(0xC).unwrap(), Scheme::Proprietary(0xC));
    // proprietary schemes are carried but cannot be processed
    let (pk, _) = hn_pair(Scheme::ProfileA, 1);
    assert!(matches!(
        conceal(
            &imsi_sub(),
            Scheme::Proprietary(0xC),
            &RoutingIndicator::default(),
            Some(&pk),
            &mut OsRng
        ),
        Err(Error::UnsupportedScheme(0xC))
    ));
}

#[test]
fn binary_decoder_rejects_malformed_identities() {
    let good = hex::decode("0100f110f0ff0000" /* 4 + … */).unwrap();
    // IMSI, 001/01, RI 0, null scheme, key 0, no output at all is accepted structurally (empty output)
    assert!(Suci::from_mobile_identity(&good).is_ok());
    assert!(Suci::from_mobile_identity(&[]).is_err());
    assert!(Suci::from_mobile_identity(&good[..6]).is_err());
    // type of identity 2 (5G-GUTI) is not a SUCI
    let mut bad = good.clone();
    bad[0] = 0x02;
    assert!(Suci::from_mobile_identity(&bad).is_err());
    // SUPI format 5 is read as IMSI (TS 24.501)
    let mut odd = good.clone();
    odd[0] = 0x51;
    assert_eq!(
        Suci::from_mobile_identity(&odd).unwrap().supi_type,
        SupiType::Imsi
    );
    // routing indicator: filler in the middle, or no digit at all
    for ri in [[0xFF, 0xFF], [0x0F, 0x01], [0xA0, 0xFF]] {
        let mut b = good.clone();
        b[4..6].copy_from_slice(&ri);
        assert!(Suci::from_mobile_identity(&b).is_err(), "{ri:?}");
    }
    // reserved protection scheme
    let mut b = good.clone();
    b[6] = 0x05;
    assert!(matches!(
        Suci::from_mobile_identity(&b),
        Err(Error::UnsupportedScheme(5))
    ));
    // a non-decimal digit in the PLMN
    let mut b = good.clone();
    b[1] = 0xAA;
    assert!(Suci::from_mobile_identity(&b).is_err());
    // LV-E length
    assert!(Suci::from_lv_e(&[0, 9, 0x01]).is_err());
    assert!(Suci::from_lv_e(&[]).is_err());
}

#[test]
fn text_decoders_reject_malformed_input() {
    let bad_sbi = [
        "suci-0-001-01-0-0-0",
        "suci-1-001-01-0-0-0-00",
        "suci-0-01-01-0-0-0-00",
        "suci-0-001-01-0-3-0-00",
        "suci-0-001-01-0-0-0-0a",
        "suci-0-001-01-0-1-0-zz",
        "suci-0-001-01-12345-0-0-12",
        "suci-0-001-01-0-0-255-12",
        "suci-0-001-01-0-16-0-12",
    ];
    for t in bad_sbi {
        assert!(t.parse::<Suci>().is_err(), "{t}");
    }
    let r = "5gc.mnc001.mcc001.3gppnetwork.org";
    let ok = format!("type0.rid0.schid0.userid12@{r}");
    assert!(ok.parse::<Suci>().is_ok());
    // an odd number of MSIN digits is fine, the filler nibble is added
    assert!(
        format!("type0.rid0.schid0.userid1@{r}")
            .parse::<Suci>()
            .is_ok()
    );
    let bad_nai = [
        "type0.rid0.schid0.userid1".to_owned(), // no realm
        format!("type0.rid0.schid1.hnkey0.ecckey00.cip00.mac00@{r}"), // wrong lengths for profile A
        format!("type0.rid0.schid1.hnkey0.cip00.ecckey00.mac00@{r}"), // wrong order
        format!("type9.rid0.schid0.userid1@{r}"), // SUPI type
        format!("type0.rid0.schid0.userid12x@{r}"), // not digits
        "type0.rid0.schid0.userid12@example.com".to_owned(), // IMSI realm is not a 3gppnetwork.org name
        format!("type0.rid0.schid0@{r}"),                    // no scheme output
        format!("type0.rid0.schid0.hnkey0.userid1@{r}"),     // the null scheme has no hnkey
    ];
    for t in &bad_nai {
        assert!(t.parse::<Suci>().is_err(), "{t}");
    }
    // ecckey with the wrong length for the profile
    let short = format!(
        "type0.rid0.schid1.hnkey0.ecckey{}.cip00.mac{}@{r}",
        "ab".repeat(31),
        "cd".repeat(8)
    );
    assert!(short.parse::<Suci>().is_err());
    // NAI field labels are matched case-insensitively
    let upper = "TYPE1.RID0.SCHID0.userid1@x".parse::<Suci>();
    assert!(upper.is_ok());
}

#[test]
fn null_scheme_nai_examples_of_ts_23_003() {
    // clause 28.7.3, and 28.15.5 (GCI is type 3 here, 2 in the binary identity)
    let gci = "00-00-5E-00-53-00";
    for (text, supi_type, format) in [
        (
            "type0.rid678.schid0.userid0999999999@5gc.mnc015.mcc234.3gppnetwork.org".to_owned(),
            SupiType::Imsi,
            0,
        ),
        (
            "type1.rid678.schid0.useriduser17@example.com".to_owned(),
            SupiType::Nai,
            1,
        ),
        (
            format!("type3.rid0.schid0.userid{gci}@5gc.mnc012.mcc345.3gppnetwork.org"),
            SupiType::Gci,
            2,
        ),
        // 28.16.5: GLI is type 2 in the NAI, 3 in the binary identity
        (
            "type2.rid0.schid0.useridbGluZS5pZA==@operator.com".to_owned(),
            SupiType::Gli,
            3,
        ),
    ] {
        let suci: Suci = text.parse().unwrap();
        assert_eq!(suci.supi_type, supi_type, "{text}");
        assert_eq!(suci.to_nai().unwrap(), text);
        assert_eq!(suci.to_mobile_identity()[0] >> 4, format, "{text}");
        assert_eq!(
            Suci::from_mobile_identity(&suci.to_mobile_identity()).unwrap(),
            suci
        );
    }
    let dotted: Suci = "type1.rid0.schid0.userida.b@example.com".parse().unwrap();
    assert_eq!(dotted.scheme_output, b"a.b");
}

#[test]
fn snpn_nai_carries_the_nid() {
    // TS 23.003 28.2 (the domain example) and 28.7.3
    let text =
        "type0.rid678.schid0.userid0999999999@5gc.nid000007ed9d5.mnc012.mcc345.3gppnetwork.org";
    let plmn = Plmn::new("345", "12").unwrap();
    let suci = Suci::from_nai_with_mnc_len(text, Some(2)).unwrap();
    assert_eq!(
        suci.home_network,
        HomeNetwork::Snpn {
            plmn,
            nid: "000007ed9d5".into()
        }
    );
    assert_eq!(suci.to_nai().unwrap(), text);
    assert_eq!(suci.to_string(), text);
    assert!(suci.to_sbi_string().is_err());
    assert_eq!(deconceal(&suci, None).unwrap().supi(), "345120999999999");
    // the binary identity has no NID field
    let back = Suci::from_mobile_identity(&suci.to_mobile_identity()).unwrap();
    assert_eq!(back.home_network, HomeNetwork::Plmn(plmn));
    assert_eq!(back.with_nid("000007ed9d5").unwrap(), suci);
    // capitals are kept
    let upper = text.replace("7ed9d5", "7ED9D5");
    assert_eq!(
        upper.parse::<Suci>().unwrap().to_nai().unwrap().len(),
        text.len()
    );
    assert!(
        upper
            .parse::<Suci>()
            .unwrap()
            .to_nai()
            .unwrap()
            .contains("7ED9D5")
    );
    for nid in ["", "000007ed9d", "000007ed9d55", "000007ed9dg"] {
        assert!(
            text.replace("000007ed9d5", nid).parse::<Suci>().is_err(),
            "{nid}"
        );
        assert!(suci.clone().with_nid(nid).is_err(), "{nid}");
    }
}

#[test]
fn anonymous_suci_with_an_empty_username() {
    // TS 23.003 28.7.3
    for (text, user) in [
        ("type1.rid678.schid0.userid@example.com", ""),
        (
            "type1.rid678.schid0.useridanonymous@example.com",
            "anonymous",
        ),
    ] {
        let suci: Suci = text.parse().unwrap();
        let subscriber = deconceal(&suci, None).unwrap();
        assert_eq!(subscriber.supi(), format!("{user}@example.com"));
        let again = conceal_with_ephemeral(
            &subscriber,
            Scheme::Null,
            &suci.routing_indicator,
            None,
            None,
        )
        .unwrap();
        assert_eq!(again.suci, suci);
        assert_eq!(again.suci.to_nai().unwrap(), text);
    }
    let (public, _) = hn_pair(Scheme::ProfileA, 1);
    let eph = PrivateKey::new([0x11; 32]);
    let empty = Subscriber::nai("", "example.com").unwrap();
    assert!(
        conceal_with_ephemeral(
            &empty,
            Scheme::ProfileA,
            &RoutingIndicator::default(),
            Some(&public),
            Some(&eph)
        )
        .is_err()
    );
}

#[test]
fn debug_output_never_contains_key_material() {
    let (pubkey, private) = hn_pair(Scheme::ProfileB, 1);
    let eph = PrivateKey::new([0x11; 32]);
    let c = conceal_with_ephemeral(
        &imsi_sub(),
        Scheme::ProfileB,
        &RoutingIndicator::default(),
        Some(&pubkey),
        Some(&eph),
    )
    .unwrap();
    let dbg = format!("{c:?} {private:?}");
    let e = c.encrypted.unwrap();
    for secret in [
        e.derived.shared.to_hex(),
        e.derived.enc_key.to_hex(),
        e.derived.mac_key.to_hex(),
        private.to_hex(),
        eph.to_hex(),
    ] {
        assert!(!dbg.contains(&secret));
    }
}
