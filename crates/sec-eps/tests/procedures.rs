//! EPS AKA roles, NAS COUNT helpers and the NH / NCC chain.

use sec_aka::{
    auc::ResyncError,
    milenage::{Milenage, Opc},
    sqn::ArraySqnPolicy,
    usim::AuthFailure,
};
use sec_core::{Key128, Plmn, Rand};
use sec_eps::{
    aka::{Hss, Ue, check_res},
    annex_a::{kenb, kenb_star, nh_initial, nh_next},
    hierarchy::{AsKeyChain, NAS_BEARER, nas_count, split_nas_count},
    keys::{Kasme, Kenb},
};

fn k() -> Key128 {
    Key128::from_hex("465b5ce8b199b49faa5f0a2ee238a6bc", "K").unwrap()
}
fn opc() -> Opc {
    Opc::from_hex("cd63cb71954a9f4e48a5994e37a02baf").unwrap()
}
fn rand() -> Rand {
    Rand::from_hex("23553cbe9637a89d218ae64dae47bf35").unwrap()
}
const SQN: [u8; 6] = [0, 0, 0, 0, 0, 0x20];
fn plmn() -> Plmn {
    Plmn::new("310", "260").unwrap()
}
fn ue() -> Ue<Milenage, ArraySqnPolicy> {
    Ue::new(Milenage::new(&k(), &opc()), ArraySqnPolicy::profile())
}
fn hss() -> Hss<Milenage> {
    Hss::new(Milenage::new(&k(), &opc()))
}

#[test]
fn ue_and_hss_agree_on_res_and_kasme() {
    let av = hss().generate(&plmn(), &rand(), &SQN, &[0x00, 0x00]);
    let ok = ue().authenticate(&plmn(), &rand(), &av.autn).unwrap();
    assert!(check_res(&av.xres, &ok.res));
    assert_eq!(ok.kasme, av.kasme);
}

#[test]
fn hss_forces_the_separation_bit_and_the_ue_requires_it() {
    // whatever AMF the operator passes, AUTN carries the bit (6.1.2)
    for amf in [[0x00, 0x00], [0x80, 0x00], [0x7f, 0xff]] {
        let av = hss().generate(&plmn(), &rand(), &SQN, &amf);
        assert_eq!(av.autn.as_bytes()[6] & 0x80, 0x80);
        assert_eq!(av.autn.as_bytes()[6] & 0x7f, amf[0] & 0x7f);
        assert!(ue().authenticate(&plmn(), &rand(), &av.autn).is_ok());
    }
    // an AUTN built by a UMTS AuC with the bit cleared is refused by an EPS UE
    let umts =
        sec_aka::auc::Auc::new(Milenage::new(&k(), &opc())).generate(&rand(), &SQN, &[0x00, 0x00]);
    assert_eq!(
        ue().authenticate(&plmn(), &rand(), &umts.autn).err(),
        Some(AuthFailure::SeparationBitNotSet)
    );
}

#[test]
fn a_different_serving_network_gives_a_different_kasme_but_the_same_res() {
    let av = hss().generate(&plmn(), &rand(), &SQN, &[0, 0]);
    let other = Plmn::new("310", "261").unwrap();
    let ok = ue().authenticate(&other, &rand(), &av.autn).unwrap();
    assert!(check_res(&av.xres, &ok.res));
    assert_ne!(
        ok.kasme, av.kasme,
        "a UE that thinks it is in another PLMN derives other keys"
    );
}

#[test]
fn res_mismatch_is_detected() {
    let av = hss().generate(&plmn(), &rand(), &SQN, &[0, 0]);
    let mut ok = ue().authenticate(&plmn(), &rand(), &av.autn).unwrap();
    assert!(check_res(&av.xres, &ok.res));
    let mut wrong = ok.res.as_bytes().to_vec();
    wrong[0] ^= 1;
    ok.res = sec_aka::Res::new(&wrong).unwrap();
    assert!(!check_res(&av.xres, &ok.res));
}

#[test]
fn replay_gives_a_sync_failure_that_the_hss_can_verify() {
    let h = hss();
    let mut u = ue();
    let av = h.generate(&plmn(), &rand(), &SQN, &[0, 0]);
    u.authenticate(&plmn(), &rand(), &av.autn).unwrap();
    let AuthFailure::SyncFailure(auts) = u.authenticate(&plmn(), &rand(), &av.autn).err().unwrap()
    else {
        panic!("expected a synchronisation failure");
    };
    let sqn_ms = h.auc().resync(&rand(), &auts).unwrap();
    assert_eq!(sqn_ms, SQN);
    // a corrupted AUTS is rejected
    let mut bad = auts;
    bad.0[13] ^= 1;
    assert_eq!(h.auc().resync(&rand(), &bad), Err(ResyncError::MacFailure));
}

#[test]
fn tampered_autn_is_a_mac_failure() {
    let av = hss().generate(&plmn(), &rand(), &SQN, &[0, 0]);
    let mut bytes = *av.autn.as_bytes();
    bytes[12] ^= 0x10;
    assert_eq!(
        ue().authenticate(&plmn(), &rand(), &sec_core::Autn(bytes))
            .err(),
        Some(AuthFailure::MacFailure)
    );
}

#[test]
fn nas_count_layout() {
    assert_eq!(nas_count(0, 0), 0);
    assert_eq!(nas_count(0x1234, 0x56), 0x0012_3456);
    assert_eq!(split_nas_count(0x0012_3456), Some((0x1234, 0x56)));
    assert_eq!(
        split_nas_count(u32::MAX),
        None,
        "2^32-1 is only a derivation input"
    );
    assert_eq!(NAS_BEARER, 0);
}

#[test]
fn key_chain_setup_follows_clause_7_2_6_2() {
    let kasme = Kasme::new([7; 32]);
    let c = AsKeyChain::new(kasme.clone(), 3);
    assert_eq!(*c.kenb(), kenb(&kasme, 3));
    assert_eq!(c.kenb_ncc(), 0);
    let (nh, ncc) = c.nh();
    assert_eq!(*nh, nh_initial(&kasme, c.kenb()));
    assert_eq!(ncc, 1, "the first NH is associated with NCC 1");
}

#[test]
fn nh_chain_advances_from_the_previous_nh() {
    let kasme = Kasme::new([7; 32]);
    let mut c = AsKeyChain::new(kasme.clone(), 0);
    let first = c.nh().0.clone();
    let (second, ncc) = c.next_hop();
    assert_eq!(*second, nh_next(&kasme, &first));
    assert_eq!(ncc, 2);
    assert_ne!(*second, first);
}

#[test]
fn network_and_ue_derive_the_same_kenb_star_for_horizontal_and_vertical_handover() {
    let kasme = Kasme::new([0x11; 32]);
    let mut mme = AsKeyChain::new(kasme.clone(), 5);
    let mut ue = AsKeyChain::new(kasme, 5);
    assert_eq!(mme.kenb(), ue.kenb());

    // X2 handover 1 with no unused NH at the source eNB: horizontal, NCC stays 0
    let star = kenb_star(mme.kenb().expose(), 100, 1300).unwrap();
    assert_eq!(
        *ue.handover(100, 1300, 0).unwrap(),
        Kenb::new(*star.expose())
    );
    assert_eq!(ue.kenb_ncc(), 0);

    // the MME computes a fresh {NH, NCC} for the path switch, the target eNB uses it at the next handover (vertical)
    let (nh, ncc) = mme.next_hop();
    assert_eq!(ncc, 2);
    let vertical = kenb_star(nh.expose(), 101, 1301).unwrap();
    let got = ue.handover(101, 1301, 2).unwrap().clone();
    assert_eq!(
        got,
        Kenb::new(*vertical.expose()),
        "the UE synchronised its NH from NCC 1 to NCC 2"
    );
    assert_eq!(ue.kenb_ncc(), 2);

    // NCC unchanged again: horizontal from the key now in use
    let horizontal = kenb_star(got.expose(), 102, 5).unwrap();
    assert_eq!(
        *ue.handover(102, 5, 2).unwrap(),
        Kenb::new(*horizontal.expose())
    );
}

#[test]
fn ue_skips_several_nh_steps_when_it_missed_handovers() {
    let kasme = Kasme::new([0x22; 32]);
    let mut mme = AsKeyChain::new(kasme.clone(), 0);
    let mut ue = AsKeyChain::new(kasme, 0);
    mme.next_hop();
    mme.next_hop();
    let (nh, ncc) = mme.next_hop();
    assert_eq!(ncc, 4);
    let want = kenb_star(nh.expose(), 7, 8).unwrap();
    assert_eq!(*ue.handover(7, 8, 4).unwrap(), Kenb::new(*want.expose()));
}

#[test]
fn ncc_is_a_three_bit_counter() {
    let mut c = AsKeyChain::new(Kasme::new([1; 32]), 0);
    assert!(c.handover(1, 1, 8).is_err());
    for _ in 0..7 {
        c.next_hop();
    }
    assert_eq!(
        c.nh().1,
        0,
        "NCC wraps from 7 to 0 (verify against TS 36.413)"
    );
}
