//! Known-answer tests: every case of `vectors/eps.json` (independent Python oracle `tools/gen_eps_vectors.py`) through the
//! typed API, comparing both the string S and the output.

use sec_core::{Plmn, hex};
use sec_eps::annex_a::*;
use sec_eps::keys::*;
use serde_json::Value;

fn load() -> Vec<Value> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/eps.json");
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    doc["cases"].as_array().unwrap().clone()
}

fn h(c: &Value, name: &str) -> Vec<u8> {
    hex::decode(c["in"][name].as_str().unwrap()).unwrap()
}
fn a<const N: usize>(c: &Value, name: &str) -> [u8; N] {
    h(c, name).try_into().unwrap()
}
fn n(c: &Value, name: &str) -> u64 {
    c["in"][name].as_u64().unwrap()
}

#[test]
fn all_oracle_vectors_match() {
    let cases = load();
    assert!(cases.len() >= 120, "the vector file lost cases");
    let mut seen = std::collections::BTreeSet::new();
    for c in &cases {
        let name = c["name"].as_str().unwrap();
        let f = c["fn"].as_str().unwrap();
        seen.insert(f.to_string());
        let want_s = hex::decode(c["s"].as_str().unwrap()).unwrap();
        let want = c["out"].as_str().unwrap();
        let (input, out): (_, String) = match f {
            "kasme" => {
                let plmn = Plmn::parse(c["in"]["plmn"].as_str().unwrap()).unwrap();
                let (ck, ik) = (Ck::new(a(c, "ck")), Ik::new(a(c, "ik")));
                let sx = a::<6>(c, "sqn_xor_ak");
                (
                    kasme_input(&plmn, &sx),
                    kasme(&ck, &ik, &plmn, &sx).to_hex(),
                )
            }
            "kenb" => {
                let k = Kasme::new(a(c, "kasme"));
                let count = n(c, "count") as u32;
                (kenb_input(count), kenb(&k, count).to_hex())
            }
            "nh" => {
                let k = Kasme::new(a(c, "kasme"));
                let sync = a::<32>(c, "sync");
                // the first NH has the KeNB as SYNC-input, later ones the previous NH: same function, two entry points
                let first = nh_initial(&k, &Kenb::new(sync)).to_hex();
                let next = nh_next(&k, &Nh::new(sync)).to_hex();
                assert_eq!(first, next, "{name}");
                (nh_input(&sync), first)
            }
            "kenb_star" => {
                let (pci, e) = (n(c, "pci") as u16, n(c, "earfcn") as u32);
                (
                    kenb_star_input(pci, e).unwrap(),
                    kenb_star(&a(c, "base"), pci, e).unwrap().to_hex(),
                )
            }
            "alg_key" => {
                let ty = [
                    AlgType::NasEnc,
                    AlgType::NasInt,
                    AlgType::RrcEnc,
                    AlgType::RrcInt,
                    AlgType::UpEnc,
                    AlgType::UpInt,
                ][n(c, "type") as usize - 1];
                let alg = n(c, "alg") as u8;
                (
                    alg_key_input(ty, alg).unwrap(),
                    hex::encode(&alg_key(&a(c, "parent"), ty, alg).unwrap()),
                )
            }
            "ck_ik_handover" | "ck_ik_srvcc" | "ck_ik_idle" => {
                let k = Kasme::new(a(c, "kasme"));
                let count = n(c, "count") as u32;
                let (input, (ck, ik)) = match f {
                    "ck_ik_handover" => (ck_ik_handover_input(count), ck_ik_handover(&k, count)),
                    "ck_ik_srvcc" => (ck_ik_srvcc_input(count), ck_ik_srvcc(&k, count)),
                    _ => (ck_ik_idle_input(count), ck_ik_idle(&k, count)),
                };
                (input, format!("{}{}", ck.to_hex(), ik.to_hex()))
            }
            "nas_token" => {
                let count = n(c, "count") as u32;
                let t = nas_token(&Kasme::new(a(c, "kasme")), count);
                assert_eq!(t.truncated(), t.expose()[30..], "{name}");
                (nas_token_input(count), t.to_hex())
            }
            "kasme_mapped_handover" => {
                let nm = n(c, "nonce_mme") as u32;
                (
                    kasme_mapped_handover_input(nm),
                    kasme_mapped_handover(&Ck::new(a(c, "ck")), &Ik::new(a(c, "ik")), nm).to_hex(),
                )
            }
            "kasme_mapped_idle" => {
                let (nu, nm) = (n(c, "nonce_ue") as u32, n(c, "nonce_mme") as u32);
                (
                    kasme_mapped_idle_input(nu, nm),
                    kasme_mapped_idle(&Ck::new(a(c, "ck")), &Ik::new(a(c, "ik")), nu, nm).to_hex(),
                )
            }
            "s_kenb" | "lwip_psk" | "s_kwt" => {
                let k = Kenb::new(a(c, "kenb"));
                let ctr = n(c, "counter") as u16;
                match f {
                    "s_kenb" => (s_kenb_input(ctr), s_kenb(&k, ctr).to_hex()),
                    "lwip_psk" => (lwip_psk_input(ctr), lwip_psk(&k, ctr).to_hex()),
                    _ => (s_kwt_input(ctr), s_kwt(&k, ctr).to_hex()),
                }
            }
            "iops_kn" => (
                iops_kn_input(&h(c, "f_n"), &h(c, "imsi")),
                iops_kn(&h(c, "mk"), &h(c, "f_n"), &h(c, "imsi"))
                    .unwrap()
                    .to_hex(),
            ),
            other => panic!("unknown function {other} in {name}"),
        };
        assert_eq!(&**input.s().unwrap(), want_s.as_slice(), "S of {name}");
        assert_eq!(out, want, "output of {name}");
    }
    for f in [
        "kasme",
        "kenb",
        "nh",
        "kenb_star",
        "alg_key",
        "ck_ik_handover",
        "nas_token",
        "kasme_mapped_handover",
        "kasme_mapped_idle",
        "ck_ik_srvcc",
        "ck_ik_idle",
        "s_kenb",
        "lwip_psk",
        "s_kwt",
        "iops_kn",
    ] {
        assert!(seen.contains(f), "no vector for {f}");
    }
}

#[test]
fn kasme_string_is_built_as_clause_a2_says() {
    // FC 0x10, P0 = SN id (3 octets) L0 = 0003, P1 = SQN xor AK (6 octets) L1 = 0006; PLMN 262-02 -> 62 f2 20
    let plmn = Plmn::new("262", "02").unwrap();
    let s = kasme_input(&plmn, &[1, 2, 3, 4, 5, 6]).s().unwrap();
    assert_eq!(
        hex::encode(&s),
        "1062f220000301020304050600 06".replace(' ', "")
    );
}

#[test]
fn kenb_star_earfcn_length_depends_on_the_value() {
    let two = kenb_star_input(5, 65535).unwrap().s().unwrap();
    let three = kenb_star_input(5, 65536).unwrap().s().unwrap();
    assert_eq!(
        hex::encode(&two),
        "13".to_string() + "0005" + "0002" + "ffff" + "0002"
    );
    assert_eq!(
        hex::encode(&three),
        "13".to_string() + "0005" + "0002" + "010000" + "0003"
    );
    assert!(kenb_star_input(5, 262_144).is_err());
    assert!(kenb_star_input(5, 262_143).is_ok());
}

#[test]
fn algorithm_identity_is_a_nibble() {
    assert!(alg_key_input(AlgType::NasEnc, 15).is_ok());
    assert!(alg_key_input(AlgType::NasEnc, 16).is_err());
    let s = alg_key_input(AlgType::UpInt, 2).unwrap().s().unwrap();
    assert_eq!(
        hex::encode(&s),
        "15".to_string() + "06" + "0001" + "02" + "0001"
    );
}

#[test]
fn algorithm_keys_are_the_128_least_significant_bits_and_differ() {
    let kasme = Kasme::new([0x42; 32]);
    let full = alg_key_input(AlgType::NasEnc, 2)
        .unwrap()
        .derive(kasme.expose())
        .unwrap();
    let keys = kasme.nas_keys(sec_ciphers::CipherAlg::Aes, sec_ciphers::IntegrityAlg::Aes);
    assert_eq!(keys.enc.expose()[..], full.expose()[16..]);
    // same algorithm number, different type: different key
    assert_ne!(keys.enc.expose(), keys.int.expose());
    // same type, different algorithm: different key
    let other = kasme.nas_keys(
        sec_ciphers::CipherAlg::Snow3g,
        sec_ciphers::IntegrityAlg::Aes,
    );
    assert_ne!(keys.enc, other.enc);
    assert_eq!(keys.int, other.int);
}

#[test]
fn as_keys_come_from_kenb_with_their_own_distinguishers() {
    let kenb = Kenb::new([9; 32]);
    let k = kenb.as_keys(sec_ciphers::CipherAlg::Aes, sec_ciphers::IntegrityAlg::Aes);
    let all = [
        k.rrc_enc.expose(),
        k.rrc_int.expose(),
        k.up_enc.expose(),
        k.up_int.expose(),
    ];
    for i in 0..4 {
        for j in i + 1..4 {
            assert_ne!(all[i], all[j]);
        }
    }
    assert_eq!(
        k.rrc_int.expose().as_slice(),
        &alg_key(kenb.expose(), AlgType::RrcInt, 2).unwrap()
    );
}

#[test]
fn the_serving_network_is_bound_into_kasme() {
    let (ck, ik, sx) = (Ck::new([1; 16]), Ik::new([2; 16]), [3; 6]);
    let a = kasme(&ck, &ik, &Plmn::new("001", "01").unwrap(), &sx);
    assert_ne!(a, kasme(&ck, &ik, &Plmn::new("001", "02").unwrap(), &sx));
    assert_ne!(a, kasme(&ck, &ik, &Plmn::new("002", "01").unwrap(), &sx));
    assert_ne!(
        a,
        kasme(&ck, &ik, &Plmn::new("001", "010").unwrap(), &sx),
        "2- and 3-digit MNC differ"
    );
    assert_ne!(
        a,
        kasme(&ck, &ik, &Plmn::new("001", "01").unwrap(), &[4; 6])
    );
    assert_ne!(
        a,
        kasme(
            &Ck::new([9; 16]),
            &ik,
            &Plmn::new("001", "01").unwrap(),
            &sx
        )
    );
}

#[test]
fn mapped_context_kenb_uses_the_all_ones_count() {
    let k = Kasme::new([5; 32]);
    assert_eq!(k.kenb_for_mapped_context(), kenb(&k, 0xFFFF_FFFF));
    assert_ne!(k.kenb_for_mapped_context(), kenb(&k, 0));
    assert_eq!(MAPPED_UL_NAS_COUNT, u32::MAX);
}

#[test]
fn debug_output_hides_keys() {
    let k = Kasme::new([0xAB; 32]);
    assert_eq!(format!("{k:?}"), "Kasme(****)");
    assert_eq!(format!("{:?}", KnasInt::new([0xCD; 16])), "KnasInt(****)");
}
