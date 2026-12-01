//! Known-answer tests: every case of `vectors/5gs.json` (independent Python oracle `tools/gen_5gs_vectors.py`) through the typed
//! API, comparing the string S (or the hash input of A.5) and the output.

use sec_5gs::{SnName, annex_a::*, keys::*, supi::Supi};
use sec_core::hex;
use sec_eps::annex_a::AlgType;
use serde_json::Value;

fn load() -> Vec<Value> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/5gs.json");
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    doc["cases"].as_array().unwrap().clone()
}

fn h(c: &Value, n: &str) -> Vec<u8> {
    hex::decode(c["in"][n].as_str().unwrap()).unwrap()
}
fn a<const N: usize>(c: &Value, n: &str) -> [u8; N] {
    h(c, n).try_into().unwrap()
}
fn num(c: &Value, n: &str) -> u64 {
    c["in"][n].as_u64().unwrap()
}
fn text<'a>(c: &'a Value, n: &str) -> &'a str {
    c["in"][n].as_str().unwrap()
}
fn alg_type(v: u64) -> AlgType {
    [
        AlgType::NasEnc,
        AlgType::NasInt,
        AlgType::RrcEnc,
        AlgType::RrcInt,
        AlgType::UpEnc,
        AlgType::UpInt,
    ][v as usize - 1]
}

#[test]
fn all_oracle_vectors_match() {
    let cases = load();
    assert!(cases.len() >= 250, "the vector file lost cases");
    let mut seen = std::collections::BTreeSet::new();
    for c in &cases {
        let name = c["name"].as_str().unwrap();
        let f = c["fn"].as_str().unwrap();
        seen.insert(f.to_string());
        let want_s = hex::decode(c["s"].as_str().unwrap()).unwrap();
        let want = c["out"].as_str().unwrap();
        // the SNN of the vectors is taken verbatim (one case uses the SNPN form)
        let snn = |c: &Value| SnName::from_raw(text(c, "snn"));
        let (s, out): (Vec<u8>, String) = match f {
            "kausf" => {
                let (ck, ik, sx) = (
                    Ck::new(a(c, "ck")),
                    Ik::new(a(c, "ik")),
                    a::<6>(c, "sqn_xor_ak"),
                );
                let n = snn(c);
                (
                    kausf_input(&n, &sx).s().unwrap().to_vec(),
                    kausf(&ck, &ik, &n, &sx).to_hex(),
                )
            }
            "ck_ik_prime" => {
                let (ck, ik, sx) = (
                    Ck::new(a(c, "ck")),
                    Ik::new(a(c, "ik")),
                    a::<6>(c, "sqn_xor_ak"),
                );
                let n = snn(c);
                let (c1, i1) = ck_ik_prime(&ck, &ik, &n, &sx);
                (
                    sec_eps::non3gpp::ck_ik_prime_input(n.as_bytes(), &sx)
                        .s()
                        .unwrap()
                        .to_vec(),
                    format!("{}{}", c1.to_hex(), i1.to_hex()),
                )
            }
            "res_star" => {
                let (ck, ik) = (Ck::new(a(c, "ck")), Ik::new(a(c, "ik")));
                let (n, rand, res) = (snn(c), a::<16>(c, "rand"), h(c, "res"));
                (
                    res_star_input(&n, &rand, &res).s().unwrap().to_vec(),
                    res_star(&ck, &ik, &n, &rand, &res).unwrap().to_hex(),
                )
            }
            "hres_star" => {
                let (rand, rs) = (a::<16>(c, "rand"), ResStar(a(c, "res_star")));
                // A.5 is SHA-256 over RAND || RES*; the "s" field holds that input
                (want_s.clone(), hres_star(&rand, &rs).to_hex())
            }
            "kseaf" => {
                let n = snn(c);
                (
                    kseaf_input(&n).s().unwrap().to_vec(),
                    kseaf(&Kausf::new(a(c, "kausf")), &n).to_hex(),
                )
            }
            "kamf" => {
                let supi = Supi::parse(text(c, "supi")).unwrap();
                let abba = Abba(h(c, "abba"));
                (
                    kamf_input(&supi, &abba).s().unwrap().to_vec(),
                    kamf(&Kseaf::new(a(c, "kseaf")), &supi, &abba).to_hex(),
                )
            }
            "alg_key" => {
                let ty = alg_type(num(c, "type"));
                let alg = num(c, "alg") as u8;
                (
                    alg_key_input(ty, alg).unwrap().s().unwrap().to_vec(),
                    hex::encode(&alg_key(&a(c, "parent"), ty, alg).unwrap()),
                )
            }
            "access_key" => {
                let (kamf_, count) = (Kamf::new(a(c, "kamf")), num(c, "count") as u32);
                let (access, out) = match num(c, "access") {
                    1 => (AccessType::ThreeGpp, kgnb(&kamf_, count).to_hex()),
                    _ => {
                        // every non-3GPP key is the same derivation under a different type
                        let o = kn3iwf(&kamf_, count).to_hex();
                        assert_eq!(o, ktngf(&kamf_, count).to_hex(), "{name}");
                        assert_eq!(o, ktwif(&kamf_, count).to_hex(), "{name}");
                        assert_eq!(o, kwagf(&kamf_, count).to_hex(), "{name}");
                        (AccessType::NonThreeGpp, o)
                    }
                };
                (access_key_input(count, access).s().unwrap().to_vec(), out)
            }
            "nh" => {
                let (k, sync) = (Kamf::new(a(c, "kamf")), a::<32>(c, "sync"));
                let first = nh_initial(&k, &Kgnb::new(sync)).to_hex();
                assert_eq!(first, nh_next(&k, &Nh::new(sync)).to_hex(), "{name}");
                (nh_input(&sync).s().unwrap().to_vec(), first)
            }
            "kng_ran_star" => {
                let t = if text(c, "target") == "gnb" {
                    RanTarget::Gnb
                } else {
                    RanTarget::NgEnb
                };
                let (pci, fr) = (num(c, "pci") as u16, num(c, "freq") as u32);
                (
                    kng_ran_star_input(t, pci, fr)
                        .unwrap()
                        .s()
                        .unwrap()
                        .to_vec(),
                    kng_ran_star(&a(c, "base"), t, pci, fr).unwrap().to_hex(),
                )
            }
            "kamf_prime" | "kasme_prime" => {
                let kind = if text(c, "kind") == "handover" {
                    MobilityKind::Handover
                } else {
                    MobilityKind::Idle
                };
                let (k, count) = (Kamf::new(a(c, "kamf")), num(c, "count") as u32);
                if f == "kamf_prime" {
                    (
                        kamf_prime_input(kind, count).s().unwrap().to_vec(),
                        kamf_prime(&k, kind, count).to_hex(),
                    )
                } else {
                    (
                        kasme_prime_input(kind, count).s().unwrap().to_vec(),
                        kasme_prime(&k, kind, count).to_hex(),
                    )
                }
            }
            "kamf_from_kasme_idle" => {
                let count = num(c, "count") as u32;
                (
                    kamf_from_kasme_idle_input(count).s().unwrap().to_vec(),
                    kamf_from_kasme_idle(&sec_eps::keys::Kasme::new(a(c, "kasme")), count).to_hex(),
                )
            }
            "kamf_from_kasme_handover" => {
                let nh = a::<32>(c, "nh");
                (
                    kamf_from_kasme_handover_input(&nh).s().unwrap().to_vec(),
                    kamf_from_kasme_handover(
                        &sec_eps::keys::Kasme::new(a(c, "kasme")),
                        &sec_eps::keys::Nh::new(nh),
                    )
                    .to_hex(),
                )
            }
            "kasme_srvcc" => {
                let count = num(c, "count") as u32;
                (
                    kasme_srvcc_input(count).s().unwrap().to_vec(),
                    kasme_srvcc(&Kamf::new(a(c, "kamf")), count).to_hex(),
                )
            }
            "ksn" => {
                let ctr = num(c, "counter") as u16;
                let out = ksn(&Kgnb::new(a(c, "key")), ctr).to_hex();
                assert_eq!(
                    out,
                    ksn_from_kenb(&sec_eps::keys::Kenb::new(a(c, "key")), ctr).to_hex()
                );
                (ksn_input(ctr).s().unwrap().to_vec(), out)
            }
            "sor_mac_iausf" => {
                let data = (!c["in"]["data"].is_null()).then(|| h(c, "data"));
                let (hdr, ctr) = (h(c, "header"), num(c, "counter") as u16);
                (
                    sor_mac_iausf_input(&hdr, ctr, data.as_deref())
                        .s()
                        .unwrap()
                        .to_vec(),
                    sor_mac_iausf(&Kausf::new(a(c, "kausf")), &hdr, ctr, data.as_deref()).to_hex(),
                )
            }
            "sor_mac_iue" => {
                let ctr = num(c, "counter") as u16;
                (
                    sor_mac_iue_input(ctr).s().unwrap().to_vec(),
                    sor_mac_iue(&Kausf::new(a(c, "kausf")), ctr).to_hex(),
                )
            }
            "upu_mac_iausf" => {
                let (d, ctr) = (h(c, "data"), num(c, "counter") as u16);
                (
                    upu_mac_iausf_input(&d, ctr).s().unwrap().to_vec(),
                    upu_mac_iausf(&Kausf::new(a(c, "kausf")), &d, ctr).to_hex(),
                )
            }
            "upu_mac_iue" => {
                let ctr = num(c, "counter") as u16;
                (
                    upu_mac_iue_input(ctr).s().unwrap().to_vec(),
                    upu_mac_iue(&Kausf::new(a(c, "kausf")), ctr).to_hex(),
                )
            }
            "tnap_key" => {
                let usage = [UsageType::IpSec, UsageType::Tnap, UsageType::TnapFt]
                    [num(c, "usage") as usize - 1];
                let p = a::<32>(c, "parent");
                let (ngf, wif) = (Ktngf::new(p), Ktwif::new(p));
                let out = match usage {
                    UsageType::IpSec => ktipsec(&ngf).to_hex(),
                    UsageType::Tnap => {
                        assert_eq!(ktnap(&ngf).to_hex(), ktnap(&wif).to_hex());
                        ktnap(&ngf).to_hex()
                    }
                    UsageType::TnapFt => {
                        assert_eq!(kft(&ngf).to_hex(), kft(&wif).to_hex());
                        kft(&wif).to_hex()
                    }
                };
                (tnap_key_input(usage).s().unwrap().to_vec(), out)
            }
            "kiab" => {
                let (cu, du) = (h(c, "cu_ip"), h(c, "du_ip"));
                (
                    kiab_input(&cu, &du).s().unwrap().to_vec(),
                    kiab(&a(c, "key"), &cu, &du).to_hex(),
                )
            }
            other => panic!("unknown function {other} in {name}"),
        };
        assert_eq!(s, want_s, "S of {name}");
        assert_eq!(out, want, "output of {name}");
    }
    for f in [
        "kausf",
        "ck_ik_prime",
        "res_star",
        "hres_star",
        "kseaf",
        "kamf",
        "alg_key",
        "access_key",
        "nh",
        "kng_ran_star",
        "kamf_prime",
        "kasme_prime",
        "kamf_from_kasme_idle",
        "kamf_from_kasme_handover",
        "kasme_srvcc",
        "ksn",
        "sor_mac_iausf",
        "sor_mac_iue",
        "upu_mac_iausf",
        "upu_mac_iue",
        "tnap_key",
        "kiab",
    ] {
        assert!(seen.contains(f), "no vector for {f}");
    }
}
