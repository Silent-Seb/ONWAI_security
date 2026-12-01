//! Hand-built strings and the "shall" rules of TS 33.501 Annex A and clause 6.9, plus the AMF/UE key chain.

use sec_5gs::{
    SnName,
    annex_a::*,
    hierarchy::{
        AsKeyChain, NAS_CONNECTION_3GPP, NAS_CONNECTION_NON_3GPP, nas_count, split_nas_count,
    },
    keys::*,
    supi::Supi,
};
use sec_ciphers::{CipherAlg, IntegrityAlg};
use sec_core::{Plmn, hex};

fn snn() -> SnName {
    SnName::from_plmn(&Plmn::new("001", "01").unwrap())
}

#[test]
fn kausf_string_is_built_as_clause_a2_says() {
    // FC 0x6A, P0 = SNN (variable length), P1 = SQN xor AK (0006)
    let s = kausf_input(&snn(), &[1, 2, 3, 4, 5, 6]).s().unwrap();
    let name = "5G:mnc001.mcc001.3gppnetwork.org";
    assert_eq!(name.len(), 32);
    let want = format!("6a{}0020010203040506 0006", hex::encode(name.as_bytes())).replace(' ', "");
    assert_eq!(hex::encode(&s), want);
}

#[test]
fn res_star_string_has_a_variable_res_length() {
    let s = res_star_input(&snn(), &[0xAA; 16], &[1, 2, 3, 4])
        .s()
        .unwrap();
    let hexs = hex::encode(&s);
    assert!(hexs.starts_with("6b"));
    assert!(hexs.ends_with(&format!("{}0004", "01020304")), "{hexs}");
    assert!(hexs.contains(&format!("{}0010", "aa".repeat(16))));
}

#[test]
fn res_star_rejects_res_outside_4_to_16_octets() {
    let (ck, ik) = (Ck::new([1; 16]), Ik::new([2; 16]));
    assert!(res_star(&ck, &ik, &snn(), &[0; 16], &[0; 3]).is_err());
    assert!(res_star(&ck, &ik, &snn(), &[0; 16], &[0; 17]).is_err());
    assert!(res_star(&ck, &ik, &snn(), &[0; 16], &[0; 4]).is_ok());
}

#[test]
fn hres_star_is_plain_sha256_of_rand_and_res_star_keeping_the_low_half() {
    // SHA-256(0^32): 66687aadf862bd776c8fc18b8e9f8e20 089714856ee233b3902a591d0d5f2925
    let h = hres_star(&[0; 16], &ResStar([0; 16]));
    assert_eq!(h.to_hex(), "089714856ee233b3902a591d0d5f2925");
}

#[test]
fn the_serving_network_is_bound_into_every_anchor_key() {
    let (ck, ik, sx) = (Ck::new([1; 16]), Ik::new([2; 16]), [3; 6]);
    let other = SnName::from_plmn(&Plmn::new("001", "02").unwrap());
    assert_ne!(kausf(&ck, &ik, &snn(), &sx), kausf(&ck, &ik, &other, &sx));
    let res = [9u8; 8];
    assert_ne!(
        res_star(&ck, &ik, &snn(), &[7; 16], &res).unwrap(),
        res_star(&ck, &ik, &other, &[7; 16], &res).unwrap()
    );
    let kausf_key = Kausf::new([5; 32]);
    assert_ne!(kseaf(&kausf_key, &snn()), kseaf(&kausf_key, &other));
    // 5G and EPS derivations never collide: different FC and parameter shapes
    let kasme = sec_eps::annex_a::kasme(&ck, &ik, &Plmn::new("001", "01").unwrap(), &sx);
    assert_ne!(kausf(&ck, &ik, &snn(), &sx).expose(), kasme.expose());
}

#[test]
fn kamf_depends_on_supi_and_abba() {
    let ks = Kseaf::new([4; 32]);
    let supi = Supi::imsi("001010000000001").unwrap();
    let base = kamf(&ks, &supi, &Abba::default());
    assert_ne!(
        base,
        kamf(
            &ks,
            &Supi::imsi("001010000000002").unwrap(),
            &Abba::default()
        )
    );
    assert_ne!(base, kamf(&ks, &supi, &Abba(vec![0, 1])));
    assert_ne!(
        base,
        kamf(&ks, &supi, &Abba(vec![0, 0, 0])),
        "ABBA is variable length, so its length is part of S"
    );
    assert_eq!(Abba::default().0, vec![0, 0]);
    // the NAI form is a character string too
    assert_ne!(
        base,
        kamf(
            &ks,
            &Supi::nai("user@example.com").unwrap(),
            &Abba::default()
        )
    );
}

#[test]
fn supi_input_checks() {
    assert!(Supi::imsi("12345").is_err());
    assert!(Supi::imsi("1234567890123456").is_err());
    assert!(Supi::imsi("00101000000000x").is_err());
    assert!(Supi::nai("nobody").is_err());
    assert!(
        Supi::nai("üser@example.com").is_err(),
        "non-ASCII needs NFKC first"
    );
    assert!(matches!(Supi::parse("001010000000001"), Ok(Supi::Imsi(_))));
    assert!(matches!(Supi::parse("a@b.c"), Ok(Supi::Nai(_))));
}

#[test]
fn algorithm_keys_use_fc_0x69_and_the_low_128_bits() {
    let kamf = Kamf::new([0x42; 32]);
    let keys = kamf.nas_keys(CipherAlg::Aes, IntegrityAlg::Aes);
    let full = alg_key_input(sec_eps::annex_a::AlgType::NasEnc, 2)
        .unwrap()
        .derive(kamf.expose())
        .unwrap();
    assert_eq!(keys.enc.expose()[..], full.expose()[16..]);
    assert_ne!(keys.enc.expose(), keys.int.expose());
    // not the same as the 4G key for the same input key: FC 0x69 versus 0x15
    let eps =
        sec_eps::annex_a::alg_key(kamf.expose(), sec_eps::annex_a::AlgType::NasEnc, 2).unwrap();
    assert_ne!(keys.enc.expose(), &eps);
    assert!(alg_key_input(sec_eps::annex_a::AlgType::NasEnc, 16).is_err());
}

#[test]
fn as_keys_have_distinct_values_and_work_for_ksn_too() {
    let k = Kgnb::new([9; 32]);
    let a = k.as_keys(CipherAlg::Snow3g, IntegrityAlg::Aes);
    let all = [
        a.rrc_enc.expose(),
        a.rrc_int.expose(),
        a.up_enc.expose(),
        a.up_int.expose(),
    ];
    for i in 0..4 {
        for j in i + 1..4 {
            assert_ne!(all[i], all[j]);
        }
    }
    let ksn = ksn(&k, 1);
    assert_ne!(
        ksn.as_keys(CipherAlg::Snow3g, IntegrityAlg::Aes).rrc_enc,
        a.rrc_enc
    );
}

#[test]
fn access_type_separates_the_3gpp_and_non_3gpp_keys() {
    let kamf = Kamf::new([6; 32]);
    assert_ne!(kgnb(&kamf, 0).expose(), kn3iwf(&kamf, 0).expose());
    assert_ne!(kn3iwf(&kamf, 0).expose(), kn3iwf(&kamf, 1).expose());
    // N5CW and AUN3 use uplink NAS COUNT 0
    assert_eq!(ktwif_n5cw(&kamf).expose(), ktwif(&kamf, 0).expose());
    assert_eq!(kwagf_aun3(&kamf).expose(), kwagf(&kamf, 0).expose());
    assert_eq!(AccessType::ThreeGpp.value(), 1);
    assert_eq!(AccessType::NonThreeGpp.value(), 2);
    // the string of A.9: FC 0x6e, P0 = COUNT (4) L0 = 0004, P1 = access type (1) L1 = 0001
    assert_eq!(
        hex::encode(
            &access_key_input(0x0102_0304, AccessType::NonThreeGpp)
                .s()
                .unwrap()
        ),
        "6e010203040004020001"
    );
}

#[test]
fn new_context_kgnb_uses_the_all_ones_count() {
    let k = Kamf::new([8; 32]);
    assert_eq!(k.kgnb_for_new_context(), kgnb(&k, u32::MAX));
}

#[test]
fn kng_ran_star_frequency_is_always_three_octets() {
    // unlike TS 33.401 A.5, L1 is fixed to 0x0003
    let s = kng_ran_star_input(RanTarget::Gnb, 5, 1300)
        .unwrap()
        .s()
        .unwrap();
    assert_eq!(
        hex::encode(&s),
        "70".to_string() + "0005" + "0002" + "000514" + "0003"
    );
    let s = kng_ran_star_input(RanTarget::NgEnb, 5, 1300)
        .unwrap()
        .s()
        .unwrap();
    assert_eq!(hex::encode(&s)[..2], *"71");
    assert!(kng_ran_star_input(RanTarget::Gnb, 5, 0x100_0000).is_err());
}

#[test]
fn the_two_kng_ran_star_functions_differ() {
    let base = [1u8; 32];
    assert_ne!(
        kng_ran_star(&base, RanTarget::Gnb, 9, 9).unwrap(),
        kng_ran_star(&base, RanTarget::NgEnb, 9, 9).unwrap()
    );
}

#[test]
fn kamf_prime_direction_and_count() {
    let k = Kamf::new([3; 32]);
    let s = kamf_prime_input(MobilityKind::Handover, 7).s().unwrap();
    assert_eq!(
        hex::encode(&s),
        "72".to_string() + "01" + "0001" + "00000007" + "0004"
    );
    let s = kamf_prime_input(MobilityKind::Idle, 7).s().unwrap();
    assert_eq!(
        hex::encode(&s),
        "72".to_string() + "00" + "0001" + "00000007" + "0004"
    );
    assert_ne!(
        kamf_prime(&k, MobilityKind::Handover, 7),
        kamf_prime(&k, MobilityKind::Idle, 7)
    );
}

#[test]
fn interworking_keys_map_between_5g_and_eps() {
    let kamf = Kamf::new([3; 32]);
    let kasme = kasme_prime(&kamf, MobilityKind::Idle, 4);
    // the mapped KASME feeds the 4G derivations
    let _ = kasme.kenb_for_mapped_context();
    let back = kamf_from_kasme_idle(&kasme, 4);
    assert_ne!(back.expose(), kamf.expose());
    let nh = sec_eps::keys::Nh::new([7; 32]);
    assert_ne!(kamf_from_kasme_handover(&kasme, &nh), back);
    // KASME_SRVCC converts into the input type of TS 33.401 A.12
    let srvcc = kasme_srvcc(&kamf, 12).into_kasme();
    let (ck, ik) = sec_eps::annex_a::ck_ik_srvcc(&srvcc, 12);
    assert_ne!(ck.expose(), ik.expose());
}

#[test]
fn sor_and_upu_macs_depend_on_every_input() {
    let k = Kausf::new([2; 32]);
    let base = sor_mac_iausf(&k, &[0x01], 1, Some(&[9, 9]));
    assert_ne!(base, sor_mac_iausf(&k, &[0x02], 1, Some(&[9, 9])));
    assert_ne!(base, sor_mac_iausf(&k, &[0x01], 2, Some(&[9, 9])));
    assert_ne!(base, sor_mac_iausf(&k, &[0x01], 1, Some(&[9, 8])));
    assert_ne!(base, sor_mac_iausf(&k, &[0x01], 1, None));
    // "P2 and L2 are not included": the string without data ends after the counter
    let s = sor_mac_iausf_input(&[0x01], 1, None).s().unwrap();
    assert_eq!(
        hex::encode(&s),
        "77".to_string() + "01" + "0001" + "0001" + "0002"
    );
    assert_ne!(sor_mac_iue(&k, 1).0, upu_mac_iue(&k, 1).0, "different FC");
    assert_ne!(
        upu_mac_iausf(&k, &[1, 2, 3], 1),
        upu_mac_iausf(&k, &[1, 2, 3], 2)
    );
}

#[test]
fn trusted_non_3gpp_keys_are_separated_by_usage_type() {
    let p = Ktngf::new([5; 32]);
    assert_ne!(ktipsec(&p).expose(), ktnap(&p).expose());
    assert_ne!(ktnap(&p).expose(), kft(&p).expose());
    // KTWIF yields the same KTNAP / KFT as a KTNGF holding the same bytes: only the usage type enters the string
    assert_eq!(ktnap(&Ktwif::new([5; 32])).expose(), ktnap(&p).expose());
}

#[test]
fn nas_count_layout_and_connection_ids() {
    assert_eq!(nas_count(0x1234, 0x56), 0x0012_3456);
    assert_eq!(split_nas_count(0x0012_3456), Some((0x1234, 0x56)));
    assert_eq!(split_nas_count(u32::MAX), None);
    assert_eq!((NAS_CONNECTION_3GPP, NAS_CONNECTION_NON_3GPP), (1, 2));
}

#[test]
fn key_chain_setup_and_ue_handover_follow_clause_6_9_2() {
    let kamf = Kamf::new([0x11; 32]);
    let mut amf = AsKeyChain::new(kamf.clone(), 5);
    let mut ue = AsKeyChain::new(kamf.clone(), 5);
    assert_eq!(amf.kgnb_ncc(), 0);
    assert_eq!(amf.nh().1, 1);
    assert_eq!(*amf.nh().0, nh_initial(&kamf, amf.kgnb()));

    // Xn handover, source has no unused NH: horizontal, NCC stays 0
    let star = kng_ran_star(amf.kgnb().expose(), RanTarget::Gnb, 100, 632628).unwrap();
    assert_eq!(
        ue.handover(RanTarget::Gnb, 100, 632628, 0)
            .unwrap()
            .expose(),
        star.expose()
    );

    // path switch: the AMF computes {NH, NCC 2}; the next handover is vertical and the UE catches up
    let (nh, ncc) = amf.next_hop();
    assert_eq!(ncc, 2);
    let vertical = kng_ran_star(nh.expose(), RanTarget::NgEnb, 101, 1300).unwrap();
    let got = ue.handover(RanTarget::NgEnb, 101, 1300, 2).unwrap().clone();
    assert_eq!(got.expose(), vertical.expose());
    assert_eq!(ue.kgnb_ncc(), 2);

    assert!(ue.handover(RanTarget::Gnb, 1, 1, 8).is_err());
}

#[test]
fn debug_output_hides_keys() {
    assert_eq!(format!("{:?}", Kamf::new([1; 32])), "Kamf(****)");
    assert_eq!(format!("{:?}", KnasInt::new([1; 16])), "KnasInt(****)");
}
