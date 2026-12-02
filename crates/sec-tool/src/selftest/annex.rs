//! The Annex A key derivation suites (TS 33.401 and TS 33.501): every case of `vectors/eps.json` and `vectors/5gs.json` through the typed API.
//!
//! The match arms are the ones of the crates' own integration tests; here a panic inside a check (an `unwrap`, or one of the
//! cross-checks between equivalent entry points) is caught by [`Suite::check`](super::Suite) and reported as a failure.

use super::{Suite, doc, vectors};
use serde_json::Value;

fn cases_of(text: &str) -> Vec<Value> {
    doc(text)["cases"].as_array().cloned().unwrap_or_default()
}

pub(super) fn eps() -> Suite {
    use eps_impl::*;
    let mut s = Suite::new(
        "eps",
        "TS 33.401 Annex A: S string and output of every derivation",
        "oracle tools/gen_eps_vectors.py",
    );
    let mut seen = std::collections::BTreeSet::new();
    for c in cases_of(vectors!("eps.json")) {
        let name = c["name"].as_str().unwrap_or("?").to_owned();
        seen.insert(c["fn"].as_str().unwrap_or("?").to_owned());
        s.check(name, || check(&c));
    }
    for f in EPS_FUNCTIONS {
        if !seen.contains(*f) {
            s.check(format!("coverage {f}"), || {
                Err(format!("no vector for {f}"))
            });
        }
    }
    s
}

pub(super) fn five_gs() -> Suite {
    use g5_impl::*;
    let mut s = Suite::new(
        "5gs",
        "TS 33.501 Annex A: S string and output of every derivation",
        "oracle tools/gen_5gs_vectors.py",
    );
    let mut seen = std::collections::BTreeSet::new();
    for c in cases_of(vectors!("5gs.json")) {
        let name = c["name"].as_str().unwrap_or("?").to_owned();
        seen.insert(c["fn"].as_str().unwrap_or("?").to_owned());
        s.check(name, || check(&c));
    }
    for f in G5_FUNCTIONS {
        if !seen.contains(*f) {
            s.check(format!("coverage {f}"), || {
                Err(format!("no vector for {f}"))
            });
        }
    }
    s
}

mod eps_impl {
    use sec_core::{Plmn, hex};
    use sec_eps::annex_a::*;
    use sec_eps::keys::*;
    use serde_json::Value;

    pub(super) const EPS_FUNCTIONS: &[&str] = &[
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
    ];

    fn h(c: &Value, name: &str) -> Vec<u8> {
        hex::decode(c["in"][name].as_str().unwrap()).unwrap()
    }
    fn a<const N: usize>(c: &Value, name: &str) -> [u8; N] {
        h(c, name).try_into().unwrap()
    }
    fn n(c: &Value, name: &str) -> u64 {
        c["in"][name].as_u64().unwrap()
    }

    pub(super) fn check(c: &Value) -> Result<(), String> {
        let name = c["name"].as_str().unwrap();
        let f = c["fn"].as_str().unwrap();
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
            other => return Err(format!("unknown function {other} in {name}")),
        };
        super::super::same_hex(
            "S",
            &input.s().map_err(|e| e.to_string())?,
            &hex::encode(&want_s),
        )?;
        super::super::same("output", out.as_str(), want)
    }
}

mod g5_impl {
    use sec_5gs::{SnName, annex_a::*, keys::*, supi::Supi};
    use sec_core::hex;
    use sec_eps::annex_a::AlgType;
    use serde_json::Value;

    pub(super) const G5_FUNCTIONS: &[&str] = &[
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
    ];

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

    pub(super) fn check(c: &Value) -> Result<(), String> {
        let name = c["name"].as_str().unwrap();
        let f = c["fn"].as_str().unwrap();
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
            other => return Err(format!("unknown function {other} in {name}")),
        };
        super::super::same_hex("S", &s, &hex::encode(&want_s))?;
        super::super::same("output", out.as_str(), want)
    }
}
