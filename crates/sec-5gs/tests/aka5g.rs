//! 5G AKA end to end: the four roles agree, the failure branches of 6.1.3.2.2 and 6.1.3.3, and the values equal the independent
//! oracle's chain for TS 35.208 test set 2 (vectors/5gs.json).

use sec_5gs::{
    SnName,
    aka5g::*,
    annex_a::{Abba, kgnb},
    keys::*,
    supi::Supi,
};
use sec_aka::{
    milenage::{Milenage, Opc},
    sqn::ArraySqnPolicy,
    usim::AuthFailure,
};
use sec_core::{Autn, Key128, Plmn, Rand};
use serde_json::Value;

fn k() -> Key128 {
    Key128::from_hex("465b5ce8b199b49faa5f0a2ee238a6bc", "K").unwrap()
}
fn opc() -> Opc {
    Opc::from_hex("cd63cb71954a9f4e48a5994e37a02baf").unwrap()
}
fn rand() -> Rand {
    Rand::from_hex("23553cbe9637a89d218ae64dae47bf35").unwrap()
}
fn snn() -> SnName {
    SnName::from_plmn(&Plmn::new("001", "01").unwrap())
}
fn supi() -> Supi {
    Supi::imsi("001010000000001").unwrap()
}
const SQN: [u8; 6] = [0, 0, 0, 0, 0, 0x20];

fn arpf() -> Arpf<Milenage> {
    Arpf::new(Milenage::new(&k(), &opc()))
}
fn ue() -> Ue<Milenage, ArraySqnPolicy> {
    Ue::new(Milenage::new(&k(), &opc()), ArraySqnPolicy::profile())
}

#[test]
fn all_four_roles_agree() {
    let he = arpf().generate_he_av(&snn(), &rand(), &SQN, &[0, 0]);
    let (rand_, autn) = (he.rand, he.autn);
    let kausf_home = he.kausf.clone();
    let (se, pending) = Ausf::derive_se_av(he, &snn());
    assert_eq!((se.rand, se.autn), (rand_, autn));

    let ue_out = ue().respond(&snn(), &rand_, &autn).unwrap();
    assert!(Seaf::check_hres_star(
        &rand_,
        &ue_out.res_star,
        &se.hxres_star
    ));
    let confirmed = pending.confirm(&ue_out.res_star).unwrap();
    assert_eq!(confirmed.kausf, kausf_home);
    assert_eq!(
        confirmed.kausf, ue_out.kausf,
        "UE and home network hold the same KAUSF"
    );
    assert_eq!(confirmed.kseaf, ue_out.kseaf, "and the same KSEAF");

    let abba = Abba::default();
    let decided = decide(true, Ok(confirmed)).unwrap();
    let kamf_net = Seaf::derive_kamf(decided.kseaf, &supi(), &abba);
    let kamf_ue = ue_out.kamf(&supi(), &abba);
    assert_eq!(kamf_net, kamf_ue);
    // downstream: the same KgNB on both sides
    assert_eq!(kgnb(&kamf_net, 0), kgnb(&kamf_ue, 0));
}

#[test]
fn values_equal_the_oracle_chain_for_milenage_test_set_2() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/5gs.json");
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let find = |prefix: &str| -> String {
        doc["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| {
                c["name"].as_str().unwrap().starts_with(prefix)
                    && c["name"].as_str().unwrap().contains("test set 2, 00101")
            })
            .unwrap_or_else(|| panic!("no vector {prefix}"))["out"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let he = arpf().generate_he_av(
        &snn(),
        &rand(),
        &[0xff, 0x9b, 0xb4, 0xd0, 0xb6, 0x07],
        &[0xb9, 0xb9],
    );
    assert_eq!(he.kausf.to_hex(), find("A.2 KAUSF"));
    assert_eq!(he.xres_star.to_hex(), find("A.4 RES*"));
    let (se, pending) = Ausf::derive_se_av(he, &snn());
    assert_eq!(se.hxres_star.to_hex(), find("A.5 HRES*"));
    let res_star = ResStar::from_hex(&find("A.4 RES*")).unwrap();
    let confirmed = pending.confirm(&res_star).unwrap();
    assert_eq!(confirmed.kseaf.to_hex(), find("A.6 KSEAF"));
    let kamf = Seaf::derive_kamf(confirmed.kseaf, &supi(), &Abba::default());
    assert_eq!(kamf.to_hex(), find("A.7 KAMF"));
}

#[test]
fn the_he_av_carries_the_separation_bit_whatever_the_operator_amf() {
    for amf in [[0x00, 0x00], [0x7f, 0xff], [0x80, 0x01]] {
        let he = arpf().generate_he_av(&snn(), &rand(), &SQN, &amf);
        assert_eq!(he.autn.as_bytes()[6] & 0x80, 0x80);
        assert_eq!(he.autn.as_bytes()[6] & 0x7f, amf[0] & 0x7f);
        assert!(ue().respond(&snn(), &he.rand, &he.autn).is_ok());
    }
}

#[test]
fn the_ue_rejects_an_autn_without_the_separation_bit() {
    let umts = sec_aka::auc::Auc::new(Milenage::new(&k(), &opc())).generate(&rand(), &SQN, &[0, 0]);
    assert_eq!(
        ue().respond(&snn(), &umts.rand, &umts.autn).err(),
        Some(AuthFailure::SeparationBitNotSet)
    );
}

#[test]
fn a_wrong_serving_network_name_gives_a_wrong_res_star_and_a_failed_confirmation() {
    let other = SnName::from_plmn(&Plmn::new("001", "02").unwrap());
    let he = arpf().generate_he_av(&snn(), &rand(), &SQN, &[0, 0]);
    let (se, pending) = Ausf::derive_se_av(he, &snn());
    // the UE thinks it is in another network: RES* differs (A.4 binds the SNN), so both checks fail
    let ue_out = ue().respond(&other, &se.rand, &se.autn).unwrap();
    assert!(!Seaf::check_hres_star(
        &se.rand,
        &ue_out.res_star,
        &se.hxres_star
    ));
    let ausf = pending.confirm(&ue_out.res_star);
    assert_eq!(ausf.as_ref().err(), Some(&ResStarMismatch));
    assert_eq!(decide(false, ausf).err(), Some(Rejection::Both));
}

#[test]
fn rejection_cases_of_clause_6_1_3_2_2() {
    let he = arpf().generate_he_av(&snn(), &rand(), &SQN, &[0, 0]);
    let (se, pending) = Ausf::derive_se_av(he, &snn());
    let good = ue().respond(&snn(), &se.rand, &se.autn).unwrap().res_star;
    let mut bad = good.clone();
    bad.0[0] ^= 1;

    // AUSF mismatch only (the SEAF saw the right RES*): a forged confirmation
    assert!(Seaf::check_hres_star(&se.rand, &good, &se.hxres_star));
    let r = pending.confirm(&bad);
    assert_eq!(decide(true, r).err(), Some(Rejection::AusfMismatch));

    // SEAF mismatch only (the AUSF got the right one)
    assert!(!Seaf::check_hres_star(&se.rand, &bad, &se.hxres_star));
    let he = arpf().generate_he_av(&snn(), &rand(), &SQN, &[0, 0]);
    let (_, pending) = Ausf::derive_se_av(he, &snn());
    assert_eq!(
        decide(false, pending.confirm(&good)).err(),
        Some(Rejection::SeafMismatch)
    );
}

#[test]
fn hxres_star_is_bound_to_rand() {
    let he = arpf().generate_he_av(&snn(), &rand(), &SQN, &[0, 0]);
    let (se, _) = Ausf::derive_se_av(he, &snn());
    let ue_out = ue().respond(&snn(), &se.rand, &se.autn).unwrap();
    let mut other = *se.rand.as_bytes();
    other[0] ^= 1;
    assert!(!Seaf::check_hres_star(
        &Rand(other),
        &ue_out.res_star,
        &se.hxres_star
    ));
}

#[test]
fn tampered_autn_is_a_mac_failure() {
    let he = arpf().generate_he_av(&snn(), &rand(), &SQN, &[0, 0]);
    for i in 0..16 {
        let mut b = *he.autn.as_bytes();
        b[i] ^= 0x01;
        let r = ue().respond(&snn(), &he.rand, &Autn(b));
        assert!(
            matches!(
                r.err(),
                Some(AuthFailure::MacFailure | AuthFailure::SeparationBitNotSet)
            ),
            "octet {i}"
        );
    }
}

#[test]
fn synchronisation_failure_and_recovery_in_the_home_network() {
    let arpf = arpf();
    let mut ue = ue();
    let he = arpf.generate_he_av(&snn(), &rand(), &SQN, &[0, 0]);
    ue.respond(&snn(), &he.rand, &he.autn).unwrap();

    // the same AV again is stale: the UE answers with an AUTS (6.1.3.3.1)
    let he2 = arpf.generate_he_av(&snn(), &rand(), &SQN, &[0, 0]);
    let AuthFailure::SyncFailure(auts) = ue.respond(&snn(), &he2.rand, &he2.autn).err().unwrap()
    else {
        panic!("expected a synchronisation failure");
    };
    // the SEAF forwards RAND and AUTS; the ARPF verifies it (6.1.3.3.2) and learns SQNMS
    let sqn_ms = arpf.resync(&rand(), &auts).unwrap();
    assert_eq!(sqn_ms, SQN);
    let mut forged = auts;
    forged.0[0] ^= 1;
    assert!(arpf.resync(&rand(), &forged).is_err());
    // with a new SQN above SQNMS the UE accepts a fresh vector
    let new_rand = Rand::from_hex("00112233445566778899aabbccddeeff").unwrap();
    let he3 = arpf.generate_he_av(&snn(), &new_rand, &[0, 0, 0, 0, 0, 0x40], &[0, 0]);
    assert!(ue.respond(&snn(), &he3.rand, &he3.autn).is_ok());
}

#[test]
fn abba_is_bound_into_kamf() {
    let he = arpf().generate_he_av(&snn(), &rand(), &SQN, &[0, 0]);
    let (se, pending) = Ausf::derive_se_av(he, &snn());
    let u = ue().respond(&snn(), &se.rand, &se.autn).unwrap();
    let c = pending.confirm(&u.res_star).unwrap();
    let net = Seaf::derive_kamf(c.kseaf, &supi(), &Abba::default());
    // a UE that was told another ABBA (bidding-down attempt) ends with another KAMF
    assert_ne!(net, u.kamf(&supi(), &Abba(vec![0, 1])));
    assert_eq!(net, u.kamf(&supi(), &Abba::default()));
}

#[test]
fn debug_output_hides_keys() {
    let he = arpf().generate_he_av(&snn(), &rand(), &SQN, &[0, 0]);
    assert!(format!("{he:?}").contains("****"));
    let kausf_hex = he.kausf.to_hex();
    assert!(!format!("{he:?}").contains(&kausf_hex));
    let (_, pending) = Ausf::derive_se_av(he, &snn());
    assert!(format!("{pending:?}").contains("****"));
}
