//! The mobility, interworking and SoR/UPU procedures against the independent oracle (vectors/mobility.json): the source AMF,
//! target AMF and UE roles run side by side and must agree with it value for value; plus the "shall" rules as negative tests.

use sec_5gs::{
    Error,
    annex_a::{RanTarget, kng_ran_star},
    handover::{
        N2KeyHandling, NasContext, SourceAmf, next_stored_nh, source_amf_registration,
        target_amf_n2, target_amf_registration, ue_n2_handover,
    },
    hierarchy::AsKeyChain,
    iab::{IabBase, kiab_cu_cp_up, kiab_for},
    interworking::{
        MAPPED_KEY_UL_COUNT, estimate_dl_count, handover_to_5g, handover_to_eps, map_to_5g_idle,
        map_to_eps_idle, ue_handover_to_5g, ue_handover_to_eps,
    },
    keys::{Kamf, Kausf, Kgnb, Ksn, SorMacIausf, UpuMacIausf},
    nas_container::{IntraN1Container, KeySetType, N1ToS1Container, NgKsi},
    sor_upu::{SorAusf, SorUe, UpuAusf, UpuUe},
};
use sec_ciphers::{CipherAlg, IntegrityAlg};
use sec_core::hex;
use sec_eps::{
    hierarchy::AsKeyChain as EpsChain,
    keys::{Kasme, Nh as EpsNh},
};
use serde_json::Value;

fn doc() -> Value {
    let path = format!("{}/../../vectors/mobility.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("{k} in {v}"))
}
fn n(v: &Value, k: &str) -> u32 {
    v[k].as_u64().unwrap_or_else(|| panic!("{k} in {v}")) as u32
}
fn h32(v: &Value, k: &str) -> [u8; 32] {
    hex::decode_array::<32>(s(v, k), "value").unwrap()
}
fn ngksi(v: u32) -> NgKsi {
    NgKsi::new(v as u8, KeySetType::Native).unwrap()
}

#[test]
fn n2_handover_roles_agree_with_the_oracle() {
    let d = doc();
    let cases = d["n2"].as_array().unwrap();
    assert_eq!(cases.len(), 12);
    for c in cases {
        let name = s(c, "name");
        let kamf = Kamf::new(h32(c, "kamf"));
        let ctx = NasContext {
            kamf: kamf.clone(),
            ngksi: ngksi(n(c, "ngksi")),
            ul_count: n(c, "ul"),
            dl_count: n(c, "dl"),
            enc: CipherAlg::Aes,
            int: IntegrityAlg::Aes,
        };
        let handling = match s(c, "mode") {
            "unchanged" => N2KeyHandling::Unchanged,
            "rekey" => N2KeyHandling::AsRekeyRequired {
                ul_count_of_last_smc: n(c, "smc_ul"),
            },
            _ => N2KeyHandling::Horizontal,
        };
        let mut source = SourceAmf {
            context: ctx.clone(),
            chain: AsKeyChain::new(kamf.clone(), n(c, "chain_ul")),
        };
        let t = source.n2_handover(handling);
        let want = &c["transfer"];
        assert_eq!(t.kamf.to_hex(), s(want, "kamf"), "{name} kamf");
        assert_eq!(t.nh.to_hex(), s(want, "nh"), "{name} nh");
        assert_eq!(u32::from(t.ncc), n(want, "ncc"), "{name} ncc");
        assert_eq!(t.key_amf_change_ind, want["change"], "{name}");
        assert_eq!(t.key_amf_h_derivation_ind, want["hder"], "{name}");
        assert_eq!(t.dl_count, n(want, "dl"), "{name}");
        assert_eq!(
            source.context.dl_count,
            n(want, "source_dl_after"),
            "{name}"
        );

        // target AMF
        let target = target_amf_n2(
            &t,
            CipherAlg::Aes,
            IntegrityAlg::Aes,
            c["algs_changed"] == true,
        )
        .unwrap();
        match c["container"].as_str() {
            Some(want) => assert_eq!(
                hex::encode(&target.container.unwrap().to_bytes()),
                want,
                "{name} container"
            ),
            None => assert!(target.container.is_none(), "{name}"),
        }
        assert_eq!(target.context.dl_count, n(c, "target_dl_after"), "{name}");
        assert_eq!(target.context.ul_count, n(c, "target_ul_after"), "{name}");
        assert_eq!(target.to_ran.nh.to_hex(), s(&c["to_ran"], "nh"), "{name}");
        assert_eq!(u32::from(target.to_ran.ncc), n(&c["to_ran"], "ncc"));
        assert_eq!(target.to_ran.nsci, c["to_ran"]["nsci"], "{name}");
        assert_eq!(
            target.stored_nh.to_hex(),
            s(&c["stored"], "nh"),
            "{name} stored NH"
        );
        assert_eq!(u32::from(target.stored_ncc), n(&c["stored"], "ncc"));

        // target RAN
        let ran = kng_ran_star(
            target.to_ran.nh.expose(),
            RanTarget::Gnb,
            n(c, "pci") as u16,
            n(c, "arfcn"),
        )
        .unwrap();
        assert_eq!(ran.to_hex(), s(c, "ran_kgnb"), "{name} RAN KNG-RAN*");

        // UE
        let ue_ctx = NasContext {
            dl_count: n(c, "ue_dl"),
            ..ctx.clone()
        };
        let ue_chain = AsKeyChain::new(kamf.clone(), n(c, "ue_chain_ul"));
        let r = ue_n2_handover(
            &ue_ctx,
            &ue_chain,
            target_container(&t, c).as_ref(),
            t.ncc,
            c["key_set_change"] == true,
            n(c, "smc_ul"),
            RanTarget::Gnb,
            n(c, "pci") as u16,
            n(c, "arfcn"),
        )
        .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(r.context.kamf.to_hex(), s(c, "ue_kamf"), "{name} UE KAMF");
        assert_eq!(r.context.ul_count, n(c, "ue_ul_after"), "{name}");
        assert_eq!(r.context.dl_count, n(c, "ue_dl_after"), "{name}");
        assert_eq!(
            r.chain.kgnb().to_hex(),
            s(c, "ue_kgnb"),
            "{name} UE KgNB equals the RAN's"
        );
    }
}

fn target_container(t: &sec_5gs::handover::N2Transfer, c: &Value) -> Option<IntraN1Container> {
    let target = target_amf_n2(
        t,
        CipherAlg::Aes,
        IntegrityAlg::Aes,
        c["algs_changed"] == true,
    )
    .unwrap();
    target.container
}

fn horizontal_case() -> (
    NasContext,
    AsKeyChain,
    sec_5gs::handover::N2Transfer,
    IntraN1Container,
) {
    let kamf = Kamf::new([5; 32]);
    let ctx = NasContext {
        kamf: kamf.clone(),
        ngksi: ngksi(2),
        ul_count: 10,
        dl_count: 20,
        enc: CipherAlg::Aes,
        int: IntegrityAlg::Aes,
    };
    let chain = AsKeyChain::new(kamf, 3);
    let mut src = SourceAmf {
        context: ctx.clone(),
        chain: chain.clone(),
    };
    let t = src.n2_handover(N2KeyHandling::Horizontal);
    let tgt = target_amf_n2(&t, CipherAlg::Aes, IntegrityAlg::Aes, false).unwrap();
    let c = tgt.container.unwrap();
    (
        NasContext {
            dl_count: 19,
            ..ctx
        },
        chain,
        t,
        c,
    )
}

#[test]
fn ue_aborts_and_keeps_its_contexts_on_any_container_defect() {
    let (ue, chain, _t, c) = horizontal_case();
    let go = |c: &IntraN1Container, change: bool| {
        ue_n2_handover(&ue, &chain, Some(c), 0, change, 1, RanTarget::Gnb, 1, 1)
    };
    assert!(go(&c, true).is_ok());
    // a bit flipped in the MAC, the algorithms, the flags or the SN
    for i in 0..IntraN1Container::LEN {
        let mut b = c.to_bytes();
        b[i] ^= 0x01;
        if let Ok(bad) = IntraN1Container::parse(&b) {
            assert!(go(&bad, true).is_err(), "octet {i} accepted");
        }
    }
    // the container names another key set
    let wrong_ksi = IntraN1Container {
        ngksi: ngksi(3),
        ..c
    };
    assert!(matches!(go(&wrong_ksi, true), Err(Error::Procedure(_))));
    // a new KAMF without keySetChangeIndicator is inconsistent
    assert!(matches!(go(&c, false), Err(Error::Procedure(_))));
    // the UE's own state is untouched by a failure (the function takes references and returns new values)
    assert_eq!(ue.dl_count, 19);
}

#[test]
fn replayed_horizontal_container_cannot_be_used_after_the_ue_moved_on() {
    let (ue, chain, _t, c) = horizontal_case();
    let first = ue_n2_handover(&ue, &chain, Some(&c), 0, true, 1, RanTarget::Gnb, 1, 1).unwrap();
    // the UE now holds the new KAMF'; the same container no longer verifies against it (new key, new estimated COUNT)
    let again = ue_n2_handover(
        &first.context,
        &first.chain,
        Some(&c),
        0,
        true,
        1,
        RanTarget::Gnb,
        1,
        1,
    );
    assert!(again.is_err());
}

#[test]
fn stored_nh_chain_advances_by_a10() {
    let kamf = Kamf::new([8; 32]);
    let mut chain = AsKeyChain::new(kamf.clone(), 0);
    let (nh1, ncc1) = {
        let (n, c) = chain.nh();
        (n.clone(), c)
    };
    let (nh2, ncc2) = next_stored_nh(&kamf, &nh1, ncc1);
    assert_eq!(chain.next_hop().0.to_hex(), nh2.to_hex());
    assert_eq!(ncc2, 2);
    assert_eq!(next_stored_nh(&kamf, &nh2, 7).1, 0, "NCC counts modulo 8");
}

#[test]
fn registration_update_matches_the_oracle() {
    for c in doc()["register"].as_array().unwrap() {
        let kamf = Kamf::new(h32(c, "kamf"));
        let ctx = NasContext {
            kamf,
            ngksi: ngksi(n(c, "ngksi")),
            ul_count: 77,
            dl_count: 88,
            enc: CipherAlg::Aes,
            int: IntegrityAlg::Aes,
        };
        let t = source_amf_registration(&ctx, n(c, "request_ul"), true);
        assert!(t.key_amf_h_derivation_ind);
        assert_eq!(t.kamf.to_hex(), s(c, "new_kamf"));
        assert_eq!(t.ngksi, ctx.ngksi, "same value and type");
        let target = target_amf_registration(&t, CipherAlg::Aes, IntegrityAlg::Aes, 77, 88);
        let ue = ctx.horizontal(n(c, "request_ul"), CipherAlg::Aes, IntegrityAlg::Aes);
        for side in [&target, &ue] {
            assert_eq!(side.kamf.to_hex(), s(c, "new_kamf"));
            assert_eq!((side.ul_count, side.dl_count), (0, 0));
            assert_eq!(side.nas_keys().int.to_hex(), s(c, "nas_int"));
            assert_eq!(side.nas_keys().enc.to_hex(), s(c, "nas_enc"));
            let chain = side.as_chain(n(c, "smc_ul"));
            assert_eq!(chain.kgnb().to_hex(), s(c, "kgnb"));
            assert_eq!(chain.nh().0.to_hex(), s(c, "nh1"));
            assert_eq!(chain.kgnb_ncc(), 0);
        }
        // without the local policy the source AMF hands over the current context unchanged
        let plain = source_amf_registration(&ctx, n(c, "request_ul"), false);
        assert!(!plain.key_amf_h_derivation_ind);
        assert_eq!(plain.kamf.to_hex(), ctx.kamf.to_hex());
        let kept = target_amf_registration(&plain, CipherAlg::Aes, IntegrityAlg::Aes, 77, 88);
        assert_eq!((kept.ul_count, kept.dl_count), (77, 88));
    }
}

#[test]
fn five_g_to_eps_matches_the_oracle() {
    for c in doc()["to_eps"].as_array().unwrap() {
        let kamf = Kamf::new(h32(c, "kamf"));
        let ng = ngksi(n(c, "ngksi"));
        // idle mode (8.5)
        let idle = map_to_eps_idle(&kamf, ng, n(c, "tau_ul"), n(c, "ul"), n(c, "dl")).unwrap();
        assert_eq!(idle.kasme.to_hex(), s(c, "kasme_idle"));
        assert_eq!(idle.eksi.bits(), 8 | ng.value, "mapped type, same value");
        assert_eq!((idle.ul_count, idle.dl_count), (n(c, "ul"), n(c, "dl")));
        // handover (8.3): AMF and UE
        let amf = handover_to_eps(&kamf, ng, n(c, "ul"), n(c, "dl")).unwrap();
        assert_eq!(amf.mapped.kasme.to_hex(), s(c, "kasme_ho"));
        assert_eq!(amf.kenb.to_hex(), s(c, "kenb"));
        assert_eq!(amf.nh.to_hex(), s(c, "nh"));
        assert_eq!(u32::from(amf.ncc), n(c, "ncc"));
        assert_eq!(hex::encode(&amf.container.to_bytes()), s(c, "container"));
        assert_eq!(amf.amf_dl_count_after, n(c, "dl") + 1);
        let ue =
            ue_handover_to_eps(&kamf, ng, n(c, "ul"), n(c, "ue_stored_dl"), amf.container).unwrap();
        assert_eq!(ue.mapped.kasme.to_hex(), s(c, "kasme_ho"));
        assert_eq!(ue.mapped.dl_count, n(c, "dl"));
        assert_eq!(ue.kenb.to_hex(), amf.kenb.to_hex());
        assert_eq!(ue.nh.to_hex(), amf.nh.to_hex());
        // a replay of an old container (the UE already moved past this COUNT) estimates a later COUNT and so a different key
        let later = ue_handover_to_eps(&kamf, ng, n(c, "ul"), n(c, "dl"), amf.container).unwrap();
        assert_ne!(later.mapped.kasme.to_hex(), amf.mapped.kasme.to_hex());
    }
}

#[test]
fn eps_to_five_g_matches_the_oracle() {
    for c in doc()["to_5g"].as_array().unwrap() {
        let kasme = Kasme::new(h32(c, "kasme"));
        let eksi = NgKsi::new(n(c, "eksi") as u8, KeySetType::Native).unwrap();
        // idle (8.2)
        let idle = map_to_5g_idle(&kasme, eksi, n(c, "tau_ul")).unwrap();
        assert_eq!(idle.kamf.to_hex(), s(c, "kamf_idle"));
        assert_eq!(idle.ngksi.ty, KeySetType::Mapped);
        assert_eq!((idle.ul_count, idle.dl_count), (0, 0));
        // handover (8.4): target AMF
        let nh = EpsNh::from_hex(s(c, "nh")).unwrap();
        let amf = handover_to_5g(&kasme, eksi, &nh, n(c, "ncc") as u8).unwrap();
        assert_eq!(amf.mapped.kamf.to_hex(), s(c, "kamf_ho"));
        assert_eq!(amf.temporary_kgnb().to_hex(), s(c, "temp_kgnb"));
        assert_eq!(amf.chain.kgnb_ncc(), 0);
        assert_eq!(amf.chain.nh().0.to_hex(), s(c, "next_nh"));
        assert_eq!(amf.chain.nh().1, 1);
        let container = amf.container(CipherAlg::Aes, IntegrityAlg::Aes).unwrap();
        assert_eq!(hex::encode(&container.to_bytes()), s(c, "container"));
        assert_eq!(container.ncc, n(c, "ncc") as u8);
        // UE: its EPS chain is synchronised to the NCC of the container
        let bytes = container.to_bytes();
        let mut eps_chain = EpsChain::new(kasme.clone(), n(c, "eps_chain_ul"));
        let ue = ue_handover_to_5g(&kasme, eksi, &mut eps_chain, &bytes).unwrap();
        assert_eq!(ue.mapped.kamf.to_hex(), s(c, "kamf_ho"));
        assert_eq!(ue.chain.kgnb().to_hex(), s(c, "temp_kgnb"));
        // any flipped bit (MAC, algorithms, ngKSI/NCC, spare octets) aborts
        for i in 0..bytes.len() {
            let mut bad = bytes;
            bad[i] ^= 0x01;
            let mut chain = EpsChain::new(kasme.clone(), n(c, "eps_chain_ul"));
            assert!(
                ue_handover_to_5g(&kasme, eksi, &mut chain, &bad).is_err(),
                "octet {i} accepted"
            );
        }
    }
}

#[test]
fn n1_to_s1_container_and_count_estimation() {
    assert_eq!(N1ToS1Container::new(0x1234).sn, 0x34);
    assert_eq!(estimate_dl_count(0x0100, 0x05).unwrap(), 0x105);
    assert_eq!(MAPPED_KEY_UL_COUNT, u32::MAX);
}

#[test]
fn sor_and_upu_match_the_oracle_and_enforce_the_counters() {
    for c in doc()["sor_upu"].as_array().unwrap() {
        let kausf = || Kausf::new(h32(c, "kausf"));
        let header = hex::decode(s(c, "header")).unwrap();
        let data = c["data"].as_str().map(|d| hex::decode(d).unwrap());
        let mut ausf = SorAusf::new(kausf());
        let mut ue = SorUe::new(kausf());
        for step in c["sor"].as_array().unwrap() {
            assert_eq!(ausf.next_counter(), Some(n(step, "counter") as u16));
            let p = ausf.protect(&header, data.as_deref(), true).unwrap();
            assert_eq!(u32::from(p.counter), n(step, "counter"));
            assert_eq!(p.mac.to_hex(), s(step, "mac"));
            let want_ack = p.expected_ack.unwrap();
            assert_eq!(want_ack.to_hex(), s(step, "ack"));
            let ack = ue
                .verify(&header, data.as_deref(), p.counter, &p.mac)
                .unwrap();
            assert_eq!(ack.to_hex(), s(step, "ack"));
            assert!(sec_5gs::sor_upu::ack_matches(
                want_ack.as_bytes(),
                ack.as_bytes()
            ));
            // the same message again is a replay
            assert_eq!(
                ue.verify(&header, data.as_deref(), p.counter, &p.mac),
                Err(Error::NotFresh("CounterSoR"))
            );
        }
        // tampered header or data, and a stale counter
        let p = ausf.protect(&header, data.as_deref(), false).unwrap();
        assert!(p.expected_ack.is_none());
        let mut bad_header = header.clone();
        bad_header[0] ^= 1;
        assert_eq!(
            ue.verify(&bad_header, data.as_deref(), p.counter, &p.mac),
            Err(Error::ProtectionMacFailure("SoR-MAC-IAUSF"))
        );
        assert_eq!(ue.stored_counter(), 2, "a failed check stores nothing");
        assert!(
            ue.verify(&header, data.as_deref(), p.counter, &SorMacIausf([0; 16]))
                .is_err()
        );
        assert!(
            ue.verify(&header, data.as_deref(), p.counter, &p.mac)
                .is_ok()
        );

        let udata = hex::decode(s(c, "update_data")).unwrap();
        let mut ausf = UpuAusf::new(kausf());
        let mut ue = UpuUe::new(kausf());
        for step in c["upu"].as_array().unwrap() {
            let p = ausf.protect(&udata, true).unwrap();
            assert_eq!(p.mac.to_hex(), s(step, "mac"));
            assert_eq!(p.expected_ack.unwrap().to_hex(), s(step, "ack"));
            assert_eq!(
                ue.verify(&udata, p.counter, &p.mac).unwrap().to_hex(),
                s(step, "ack")
            );
        }
        assert_eq!(ue.stored_counter(), 2);
        assert_eq!(
            ue.verify(&udata, 0, &UpuMacIausf([0; 16])),
            Err(Error::NotFresh("CounterUPU")),
            "counter 0 is never accepted"
        );
    }
}

#[test]
fn counters_run_out_and_never_use_zero() {
    let mut ausf = SorAusf::new(Kausf::new([1; 32]));
    assert_eq!(ausf.next_counter(), Some(1));
    for expected in 1..=u16::MAX {
        let p = ausf.protect(b"\x01", None, false).unwrap();
        assert_eq!(p.counter, expected);
    }
    assert_eq!(ausf.next_counter(), None);
    assert_eq!(
        ausf.protect(b"\x01", None, false),
        Err(Error::CounterExhausted("CounterSoR"))
    );
    let mut upu = UpuAusf::new(Kausf::new([1; 32]));
    for _ in 1..=u16::MAX {
        upu.protect(b"x", false).unwrap();
    }
    assert!(matches!(
        upu.protect(b"x", false),
        Err(Error::CounterExhausted(_))
    ));
    // a fresh KAUSF resumes the service
    assert_eq!(SorAusf::new(Kausf::new([2; 32])).next_counter(), Some(1));
}

#[test]
fn kiab_uses_the_right_base_key_and_addresses() {
    let kg = Kgnb::new([1; 32]);
    let ksn = Ksn::new([2; 32]);
    let sk = sec_eps::keys::SKenb::new([3; 32]);
    let cu = [10, 0, 0, 1];
    let du = [10, 0, 0, 2];
    let a = kiab_for(IabBase::Kgnb(&kg), &cu, &du).unwrap();
    assert_eq!(a, sec_5gs::annex_a::kiab(kg.expose(), &cu, &du));
    assert_ne!(a, kiab_for(IabBase::Ksn(&ksn), &cu, &du).unwrap());
    assert_ne!(a, kiab_for(IabBase::SKgnb(&sk), &cu, &du).unwrap());
    // CP-UP separation: only P0 differs
    let (cp, up) = kiab_cu_cp_up(IabBase::Kgnb(&kg), &cu, &[10, 0, 0, 9], &du).unwrap();
    assert_eq!(cp, a);
    assert_ne!(cp, up);
    // IPv6 is 16 octets; anything else is refused
    assert!(kiab_for(IabBase::Kgnb(&kg), &[0xfd; 16], &du).is_ok());
    assert!(kiab_for(IabBase::Kgnb(&kg), &[1, 2, 3], &du).is_err());
    assert!(kiab_for(IabBase::Kgnb(&kg), &cu, &[]).is_err());
}
