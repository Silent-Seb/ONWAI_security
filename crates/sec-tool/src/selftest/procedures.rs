//! Suites for SUCI, mobility and interworking, non-3GPP access and NAS security.

use sec_5gs::{
    annex_a::{RanTarget, kng_ran_star},
    handover::{
        N2KeyHandling, NasContext, SourceAmf, source_amf_registration, target_amf_n2,
        target_amf_registration, ue_n2_handover,
    },
    hierarchy::AsKeyChain,
    interworking::{
        handover_to_5g, handover_to_eps, map_to_5g_idle, map_to_eps_idle, ue_handover_to_5g,
        ue_handover_to_eps,
    },
    keys::{Kamf, Kausf},
    n3gpp::{
        self,
        eap5g::{Eap5g, Message},
        ikev2::{self, Prf},
    },
    nas_container::{KeySetType, NgKsi},
    sor_upu::{SorAusf, SorUe, UpuAusf, UpuUe},
};
use sec_ciphers::{CipherAlg, Direction, IntegrityAlg};
use sec_core::{Key128, Plmn, hex};
use sec_eps::{
    eap_aka_prime::Msk,
    hierarchy::AsKeyChain as EpsChain,
    keys::{Kasme, Nh as EpsNh},
};
use sec_nas::{
    Connection, Generation, HeaderType, Keys, NasCount,
    protect::{eps_service_request, protect, unprotect, verify_eps_service_request},
};
use sec_suci::{
    HomeNetworkKey, PrivateKey, RoutingIndicator, Scheme, Subscriber, Suci, conceal_with_ephemeral,
    deconceal, ecies,
};
use serde_json::Value;

use super::{Suite, arr, bytes, cases, doc, err, num, same, same_hex, text, vectors};

// ---------------------------------------------------------------- SUCI

fn key32(c: &Value, k: &str) -> Result<PrivateKey, String> {
    Ok(PrivateKey::new(arr(c, k)?))
}

fn suci_subscriber(c: &Value) -> Result<Subscriber, String> {
    if num(c, "supi_type")? == 0 {
        Subscriber::imsi(
            Plmn::new(text(c, "mcc")?, text(c, "mnc")?).map_err(err)?,
            text(c, "msin")?,
        )
        .map_err(err)
    } else {
        Subscriber::nai(text(c, "username")?, text(c, "realm")?).map_err(err)
    }
}

fn suci_scheme(c: &Value) -> Result<Scheme, String> {
    match text(c, "scheme")? {
        "null" => Ok(Scheme::Null),
        "A" => Ok(Scheme::ProfileA),
        "B" => Ok(Scheme::ProfileB),
        o => Err(format!("scheme {o}")),
    }
}

/// Conceals, compares the scheme output and every intermediate key, and de-conceals; returns the SUCI.
fn suci_case(c: &Value, ri: &str, key_id: u8) -> Result<Suci, String> {
    let sub = suci_subscriber(c)?;
    let scheme = suci_scheme(c)?;
    let hn = c
        .get("hn_public")
        .map(|_| -> Result<HomeNetworkKey, String> {
            Ok(HomeNetworkKey {
                id: key_id,
                public: bytes(c, "hn_public")?,
            })
        })
        .transpose()?;
    let eph = c
        .get("eph_private")
        .map(|_| key32(c, "eph_private"))
        .transpose()?;
    let out = conceal_with_ephemeral(
        &sub,
        scheme,
        &RoutingIndicator::new(ri).map_err(err)?,
        hn.as_ref(),
        eph.as_ref(),
    )
    .map_err(err)?;
    same_hex(
        "scheme output",
        &out.suci.scheme_output,
        text(c, "scheme_output")?,
    )?;
    same_hex(
        "scheme input",
        &sub.scheme_input(),
        text(c, "scheme_input")?,
    )?;
    if let Some(e) = &out.encrypted {
        same_hex("Z", e.derived.shared.expose(), text(c, "shared")?)?;
        same_hex("EK", e.derived.enc_key.expose(), text(c, "enc_key")?)?;
        same_hex("MK", e.derived.mac_key.expose(), text(c, "mac_key")?)?;
        same_hex("ciphertext", &e.ciphertext, text(c, "ciphertext")?)?;
        same_hex("tag", &e.mac, text(c, "mac")?)?;
    }
    let hp = c
        .get("hn_private")
        .map(|_| key32(c, "hn_private"))
        .transpose()?;
    same(
        "de-concealed SUPI",
        deconceal(&out.suci, hp.as_ref()).map_err(err)?,
        sub,
    )?;
    Ok(out.suci)
}

pub(super) fn suci_spec() -> Suite {
    let mut s = Suite::new(
        "suci-spec",
        "SUCI null scheme and ECIES profiles A and B: every value listed",
        "spec TS 33.501 C.4",
    );
    let d = doc(vectors!("suci_spec.json"));
    for c in cases(&d, "cases") {
        s.check(text(c, "ref").unwrap_or("?").to_owned(), || {
            let suci = suci_case(c, "0", if text(c, "scheme")? == "null" { 0 } else { 1 })?;
            if num(c, "supi_type")? == 1 {
                let nai = suci.to_nai().map_err(err)?;
                let field = nai
                    .split_once("hnkey1.")
                    .or_else(|| nai.split_once("schid0."))
                    .ok_or("NAI form")?
                    .1
                    .split('@')
                    .next()
                    .unwrap_or("");
                if !field.eq_ignore_ascii_case(text(c, "scheme_output_text")?) {
                    return Err(format!("scheme output text: got {field}"));
                }
            }
            Ok(())
        });
    }
    s
}

pub(super) fn suci_oracle() -> Suite {
    let mut s = Suite::new(
        "suci",
        "SUCI end to end: conceal, the binary / suci-0- / NAI encodings and their parsing, de-conceal",
        "oracle tools/gen_suci_vectors.py",
    );
    let d = doc(vectors!("suci.json"));
    for c in cases(&d, "cases") {
        s.check(text(c, "name").unwrap_or("?").to_owned(), || {
            let suci = suci_case(c, text(c, "ri")?, num(c, "hn_key_id")? as u8)?;
            same_hex(
                "binary 5GS mobile identity",
                &suci.to_mobile_identity(),
                text(c, "mobile_identity")?,
            )?;
            same(
                "NAI form",
                suci.to_nai().map_err(err)?.as_str(),
                text(c, "nai")?,
            )?;
            if num(c, "supi_type")? == 0 {
                same(
                    "suci-0 text",
                    suci.to_sbi_string().map_err(err)?.as_str(),
                    text(c, "sbi")?,
                )?;
                same(
                    "parsed suci-0 text",
                    text(c, "sbi")?.parse::<Suci>().map_err(err)?,
                    suci.clone(),
                )?;
            }
            same(
                "parsed binary form",
                Suci::from_mobile_identity(&bytes(c, "mobile_identity")?).map_err(err)?,
                suci.clone(),
            )?;
            let lv = suci.to_lv_e().unwrap();
            same("parsed LV-E", Suci::from_lv_e(&lv).map_err(err)?, suci)
        });
    }
    // the public key of every C.4 home network key pair is derived from its private key
    let spec = doc(vectors!("suci_spec.json"));
    for c in cases(&spec, "cases") {
        if let Some(p) = match c["scheme"].as_str() {
            Some("A") => Some(ecies::Profile::A),
            Some("B") => Some(ecies::Profile::B),
            _ => None,
        } {
            s.check(
                format!("home key pair of {}", text(c, "ref").unwrap_or("?")),
                || {
                    same_hex(
                        "public key",
                        &ecies::public_key(p, &key32(c, "hn_private")?).map_err(err)?,
                        text(c, "hn_public")?,
                    )
                },
            );
        }
    }
    s
}

// ---------------------------------------------------------------- mobility

fn h32(v: &Value, k: &str) -> Result<[u8; 32], String> {
    arr(v, k)
}

fn native(v: u64) -> Result<NgKsi, String> {
    NgKsi::new(v as u8, KeySetType::Native).map_err(err)
}

pub(super) fn mobility() -> Suite {
    let mut s = Suite::new(
        "mobility",
        "N2 handover (source AMF, target AMF, RAN, UE), registration update, 5G<->EPS mapping, SoR/UPU protection",
        "oracle tools/gen_mobility_vectors.py",
    );
    let d = doc(vectors!("mobility.json"));
    for c in cases(&d, "n2") {
        s.check(format!("n2 {}", text(c, "name").unwrap_or("?")), || {
            let kamf = Kamf::new(h32(c, "kamf")?);
            let (ul, dl, chain_ul, smc_ul) = (
                num(c, "ul")? as u32,
                num(c, "dl")? as u32,
                num(c, "chain_ul")? as u32,
                num(c, "smc_ul")? as u32,
            );
            let ctx = NasContext {
                kamf: kamf.clone(),
                ngksi: native(num(c, "ngksi")?)?,
                ul_count: ul,
                dl_count: dl,
                enc: CipherAlg::Aes,
                int: IntegrityAlg::Aes,
            };
            let handling = match text(c, "mode")? {
                "unchanged" => N2KeyHandling::Unchanged,
                "rekey" => N2KeyHandling::AsRekeyRequired {
                    ul_count_of_last_smc: smc_ul,
                },
                _ => N2KeyHandling::Horizontal,
            };
            let mut source = SourceAmf {
                context: ctx.clone(),
                chain: AsKeyChain::new(kamf.clone(), chain_ul),
            };
            let t = source.n2_handover(handling);
            let want = field_of(c, "transfer")?;
            same("KAMF sent", t.kamf.to_hex().as_str(), text(want, "kamf")?)?;
            same("NH sent", t.nh.to_hex().as_str(), text(want, "nh")?)?;
            same("NCC sent", u64::from(t.ncc), num(want, "ncc")?)?;
            same(
                "keyAmfChangeInd",
                t.key_amf_change_ind,
                want["change"] == true,
            )?;
            same(
                "keyAmfHDerivationInd",
                t.key_amf_h_derivation_ind,
                want["hder"] == true,
            )?;
            same(
                "source DL COUNT after",
                u64::from(source.context.dl_count),
                num(want, "source_dl_after")?,
            )?;
            let target = target_amf_n2(
                &t,
                CipherAlg::Aes,
                IntegrityAlg::Aes,
                c["algs_changed"] == true,
            )
            .map_err(err)?;
            match c["container"].as_str() {
                Some(w) => same_hex(
                    "container",
                    &target.container.ok_or("no container")?.to_bytes(),
                    w,
                )?,
                None => same("no container", target.container.is_none(), true)?,
            }
            same(
                "target DL COUNT",
                u64::from(target.context.dl_count),
                num(c, "target_dl_after")?,
            )?;
            same(
                "target UL COUNT",
                u64::from(target.context.ul_count),
                num(c, "target_ul_after")?,
            )?;
            same(
                "NSCI",
                target.to_ran.nsci,
                field_of(c, "to_ran")?["nsci"] == true,
            )?;
            same(
                "stored NH",
                target.stored_nh.to_hex().as_str(),
                text(field_of(c, "stored")?, "nh")?,
            )?;
            let (pci, arfcn) = (num(c, "pci")? as u16, num(c, "arfcn")? as u32);
            let ran =
                kng_ran_star(target.to_ran.nh.expose(), RanTarget::Gnb, pci, arfcn).map_err(err)?;
            same("RAN KNG-RAN*", ran.to_hex().as_str(), text(c, "ran_kgnb")?)?;
            let ue = ue_n2_handover(
                &NasContext {
                    dl_count: num(c, "ue_dl")? as u32,
                    ..ctx
                },
                &AsKeyChain::new(kamf, num(c, "ue_chain_ul")? as u32),
                target.container.as_ref(),
                t.ncc,
                c["key_set_change"] == true,
                smc_ul,
                RanTarget::Gnb,
                pci,
                arfcn,
            )
            .map_err(err)?;
            same(
                "UE KAMF",
                ue.context.kamf.to_hex().as_str(),
                text(c, "ue_kamf")?,
            )?;
            same(
                "UE UL COUNT",
                u64::from(ue.context.ul_count),
                num(c, "ue_ul_after")?,
            )?;
            same(
                "UE DL COUNT",
                u64::from(ue.context.dl_count),
                num(c, "ue_dl_after")?,
            )?;
            same(
                "UE KgNB = RAN KNG-RAN*",
                ue.chain.kgnb().to_hex().as_str(),
                text(c, "ue_kgnb")?,
            )
        });
    }
    for (i, c) in cases(&d, "register").into_iter().enumerate() {
        s.check(format!("registration update {i}"), || {
            let ctx = NasContext {
                kamf: Kamf::new(h32(c, "kamf")?),
                ngksi: native(num(c, "ngksi")?)?,
                ul_count: 77,
                dl_count: 88,
                enc: CipherAlg::Aes,
                int: IntegrityAlg::Aes,
            };
            let req = num(c, "request_ul")? as u32;
            let t = source_amf_registration(&ctx, req, true);
            same("KAMF'", t.kamf.to_hex().as_str(), text(c, "new_kamf")?)?;
            let target = target_amf_registration(&t, CipherAlg::Aes, IntegrityAlg::Aes, 77, 88);
            let ue = ctx.horizontal(req, CipherAlg::Aes, IntegrityAlg::Aes);
            for side in [&target, &ue] {
                same("COUNTs reset", (side.ul_count, side.dl_count), (0, 0))?;
                same(
                    "KNASint",
                    side.nas_keys().int.to_hex().as_str(),
                    text(c, "nas_int")?,
                )?;
                let chain = side.as_chain(num(c, "smc_ul")? as u32);
                same("KgNB", chain.kgnb().to_hex().as_str(), text(c, "kgnb")?)?;
                same("NH", chain.nh().0.to_hex().as_str(), text(c, "nh1")?)?;
            }
            Ok(())
        });
    }
    for (i, c) in cases(&d, "to_eps").into_iter().enumerate() {
        s.check(format!("5GS to EPS {i}"), || {
            let kamf = Kamf::new(h32(c, "kamf")?);
            let ng = native(num(c, "ngksi")?)?;
            let (ul, dl) = (num(c, "ul")? as u32, num(c, "dl")? as u32);
            same(
                "K'ASME idle",
                map_to_eps_idle(&kamf, ng, num(c, "tau_ul")? as u32, ul, dl)
                    .map_err(err)?
                    .kasme
                    .to_hex()
                    .as_str(),
                text(c, "kasme_idle")?,
            )?;
            let amf = handover_to_eps(&kamf, ng, ul, dl).map_err(err)?;
            same(
                "K'ASME handover",
                amf.mapped.kasme.to_hex().as_str(),
                text(c, "kasme_ho")?,
            )?;
            same("KeNB", amf.kenb.to_hex().as_str(), text(c, "kenb")?)?;
            same("NH", amf.nh.to_hex().as_str(), text(c, "nh")?)?;
            same_hex(
                "container",
                &amf.container.to_bytes(),
                text(c, "container")?,
            )?;
            let ue =
                ue_handover_to_eps(&kamf, ng, ul, num(c, "ue_stored_dl")? as u32, amf.container)
                    .map_err(err)?;
            same(
                "UE K'ASME",
                ue.mapped.kasme.to_hex(),
                amf.mapped.kasme.to_hex(),
            )
        });
    }
    for (i, c) in cases(&d, "to_5g").into_iter().enumerate() {
        s.check(format!("EPS to 5GS {i}"), || {
            let kasme = Kasme::new(h32(c, "kasme")?);
            let eksi = native(num(c, "eksi")?)?;
            same(
                "KAMF' idle",
                map_to_5g_idle(&kasme, eksi, num(c, "tau_ul")? as u32)
                    .map_err(err)?
                    .kamf
                    .to_hex()
                    .as_str(),
                text(c, "kamf_idle")?,
            )?;
            let nh = EpsNh::new(h32(c, "nh")?);
            let amf = handover_to_5g(&kasme, eksi, &nh, num(c, "ncc")? as u8).map_err(err)?;
            same(
                "KAMF' handover",
                amf.mapped.kamf.to_hex().as_str(),
                text(c, "kamf_ho")?,
            )?;
            same(
                "temporary KgNB",
                amf.temporary_kgnb().to_hex().as_str(),
                text(c, "temp_kgnb")?,
            )?;
            same(
                "next NH",
                amf.chain.nh().0.to_hex().as_str(),
                text(c, "next_nh")?,
            )?;
            let container = amf
                .container(CipherAlg::Aes, IntegrityAlg::Aes)
                .map_err(err)?;
            same_hex("container", &container.to_bytes(), text(c, "container")?)?;
            let mut chain = EpsChain::new(kasme.clone(), num(c, "eps_chain_ul")? as u32);
            let ue =
                ue_handover_to_5g(&kasme, eksi, &mut chain, &container.to_bytes()).map_err(err)?;
            same(
                "UE KAMF'",
                ue.mapped.kamf.to_hex(),
                amf.mapped.kamf.to_hex(),
            )
        });
    }
    for (i, c) in cases(&d, "sor_upu").into_iter().enumerate() {
        s.check(format!("SoR/UPU protection {i}"), || {
            let kausf = || h32(c, "kausf").map(Kausf::new);
            let header = bytes(c, "header")?;
            let data = c["data"]
                .as_str()
                .map(|x| hex::decode(x).map_err(err))
                .transpose()?;
            let (mut ausf, mut ue) = (SorAusf::new(kausf()?), SorUe::new(kausf()?));
            for step in c["sor"].as_array().ok_or("sor")? {
                let p = ausf.protect(&header, data.as_deref(), true).map_err(err)?;
                same("SoR-MAC-IAUSF", p.mac.to_hex().as_str(), text(step, "mac")?)?;
                let ack = ue
                    .verify(&header, data.as_deref(), p.counter, &p.mac)
                    .map_err(err)?;
                same("SoR-MAC-IUE", ack.to_hex().as_str(), text(step, "ack")?)?;
                same(
                    "replay is rejected",
                    ue.verify(&header, data.as_deref(), p.counter, &p.mac)
                        .is_err(),
                    true,
                )?;
            }
            let udata = bytes(c, "update_data")?;
            let (mut ausf, mut ue) = (UpuAusf::new(kausf()?), UpuUe::new(kausf()?));
            for step in c["upu"].as_array().ok_or("upu")? {
                let p = ausf.protect(&udata, true).map_err(err)?;
                same("UPU-MAC-IAUSF", p.mac.to_hex().as_str(), text(step, "mac")?)?;
                same(
                    "UPU-MAC-IUE",
                    ue.verify(&udata, p.counter, &p.mac)
                        .map_err(err)?
                        .to_hex()
                        .as_str(),
                    text(step, "ack")?,
                )?;
            }
            Ok(())
        });
    }
    s
}

fn field_of<'a>(v: &'a Value, k: &str) -> Result<&'a Value, String> {
    super::field(v, k)
}

// ---------------------------------------------------------------- non-3GPP access

pub(super) fn n3gpp() -> Suite {
    let mut s = Suite::new(
        "n3gpp",
        "KN3IWF, KTNGF, KTIPSec, KTNAP, KFT, KTWIF, KWAGF, AUN3 PMK, IKEv2 AUTH values, EAP-5G envelope",
        "oracle tools/gen_n3gpp_vectors.py",
    );
    let d = doc(vectors!("n3gpp.json"));
    for (i, c) in cases(&d, "keys").into_iter().enumerate() {
        s.check(
            format!("keys {i} (UL COUNT {})", num(c, "ul").unwrap_or(0)),
            || {
                let kamf = Kamf::new(h32(c, "kamf")?);
                let ul = num(c, "ul")? as u32;
                same(
                    "KN3IWF",
                    n3gpp::untrusted_access(&kamf, ul).to_hex().as_str(),
                    text(c, "access_key")?,
                )?;
                let t = n3gpp::trusted_tngf(&kamf, ul);
                same("KTNGF", t.ktngf.to_hex().as_str(), text(c, "access_key")?)?;
                same("KTIPSec", t.ktipsec.to_hex().as_str(), text(c, "ktipsec")?)?;
                same("KTNAP", t.ktnap.to_hex().as_str(), text(c, "ktnap")?)?;
                same("KFT", t.kft.to_hex().as_str(), text(c, "kft")?)?;
                same(
                    "KWAGF",
                    n3gpp::wireline(&kamf, ul).to_hex().as_str(),
                    text(c, "access_key")?,
                )?;
                let w = n3gpp::trusted_twif_n5cw(&kamf);
                same(
                    "N5CW KTWIF",
                    w.ktwif.to_hex().as_str(),
                    text(c, "n5cw_ktwif")?,
                )?;
                same(
                    "N5CW KTNAP",
                    w.ktnap.to_hex().as_str(),
                    text(c, "n5cw_ktnap")?,
                )?;
                same("N5CW KFT", w.kft.to_hex().as_str(), text(c, "n5cw_kft")?)?;
                let (kw, pmk) = n3gpp::aun3_with_hierarchy(&kamf);
                same("AUN3 KWAGF", kw.to_hex().as_str(), text(c, "n5cw_ktwif")?)?;
                same("AUN3 PMK", pmk.to_hex(), kw.to_hex())?;
                same(
                    "AUN3 PMK from MSK",
                    n3gpp::aun3_without_hierarchy(&Msk::new(arr(c, "msk")?))
                        .to_hex()
                        .as_str(),
                    text(c, "aun3_pmk")?,
                )
            },
        );
    }
    for (i, c) in cases(&d, "ikev2").into_iter().enumerate() {
        s.check(
            format!(
                "IKEv2 AUTH {i} ({} {} prf {})",
                text(c, "kind").unwrap_or("?"),
                text(c, "role").unwrap_or("?"),
                num(c, "prf").unwrap_or(0)
            ),
            || {
                let prf = Prf::from_id(num(c, "prf")? as u16).ok_or("prf")?;
                let (secret, sk, id) =
                    (bytes(c, "secret")?, bytes(c, "sk_p")?, bytes(c, "id_body")?);
                same_hex("MACedID", &prf.compute(&sk, &id), text(c, "maced_id")?)?;
                same_hex(
                    "key pad",
                    &prf.compute(&secret, ikev2::KEY_PAD),
                    text(c, "key_pad")?,
                )?;
                let a = ikev2::auth(
                    prf,
                    &secret,
                    &bytes(c, "real_message")?,
                    &bytes(c, "peer_nonce")?,
                    &sk,
                    &id,
                );
                same_hex("AUTH", &a, text(c, "auth")?)
            },
        );
    }
    for (i, c) in cases(&d, "eap5g").into_iter().enumerate() {
        s.check(format!("EAP-5G packet {i}"), || {
            let m = Message {
                identifier: num(c, "identifier")? as u8,
                message_id: num(c, "message_id")? as u8,
                spare: 0,
                extensions: bytes(c, "extensions")?,
            };
            let p = if num(c, "code")? == 1 {
                Eap5g::Request(m)
            } else {
                Eap5g::Response(m)
            };
            same_hex("encoded", &p.encode().map_err(err)?, text(c, "packet")?)?;
            same(
                "parsed",
                Eap5g::parse(&bytes(c, "packet")?).map_err(err)?,
                p,
            )
        });
    }
    s
}

// ---------------------------------------------------------------- NAS

pub(super) fn nas() -> Suite {
    let mut s = Suite::new(
        "nas",
        "NAS protection: ciphering, MAC, headers, COUNT estimation (EPS and 5GS)",
        "oracles tools/gen_nas_vectors.py and tools/gen_nas_eps_vectors.py",
    );
    let d = doc(vectors!("nas.json"));
    let eps = doc(vectors!("nas_eps.json"));
    let all = cases(&d, "cases").into_iter().chain(cases(&eps, "cases"));
    for (i, c) in all.enumerate() {
        let id = format!(
            "{} conn {} {} type {} NEA{}/NIA{} #{i}",
            text(c, "gen").unwrap_or("?"),
            num(c, "conn").unwrap_or(0),
            if num(c, "dir").unwrap_or(0) == 0 {
                "UL"
            } else {
                "DL"
            },
            num(c, "htype").unwrap_or(0),
            num(c, "enc_alg").unwrap_or(0),
            num(c, "int_alg").unwrap_or(0)
        );
        s.check(id, || {
            let keys = Keys {
                int_key: Key128::new(arr(c, "kint")?),
                enc_key: Key128::new(arr(c, "kenc")?),
                int_alg: IntegrityAlg::from_number(num(c, "int_alg")? as u8).map_err(err)?,
                enc_alg: CipherAlg::from_number(num(c, "enc_alg")? as u8).map_err(err)?,
            };
            let generation = if text(c, "gen")? == "5g" {
                Generation::Nr
            } else {
                Generation::Eps
            };
            let conn = if num(c, "conn")? == 2 {
                Connection::NonThreeGpp
            } else {
                Connection::ThreeGpp
            };
            let dir = if num(c, "dir")? == 0 {
                Direction::Uplink
            } else {
                Direction::Downlink
            };
            let count = NasCount::from_value(num(c, "count")? as u32).map_err(err)?;
            let ht = HeaderType::from_value(num(c, "htype")? as u8).ok_or("header type")?;
            let plain = bytes(c, "plain")?;
            let out = protect(generation, &keys, conn, dir, count, ht, &plain).map_err(err)?;
            same_hex("protected message", &out, text(c, "protected")?)?;
            let last = count
                .value()
                .checked_sub(1)
                .and_then(|v| NasCount::from_value(v).ok());
            let u = unprotect(generation, &keys, conn, dir, last, &out).map_err(err)?;
            same("deciphered message", u.plain, plain)?;
            same("estimated COUNT", u.count, count)
        });
    }
    for (i, c) in cases(&d, "service_request").into_iter().enumerate() {
        s.check(format!("EPS SERVICE REQUEST {i}"), || {
            let keys = Keys {
                int_key: Key128::new(arr(c, "kint")?),
                enc_key: Key128::new([0; 16]),
                int_alg: IntegrityAlg::Aes,
                enc_alg: CipherAlg::Null,
            };
            let count = NasCount::from_value(num(c, "count")? as u32).map_err(err)?;
            let m = eps_service_request(&keys, num(c, "ksi")? as u8, count).map_err(err)?;
            same_hex("message", &m, text(c, "message")?)?;
            let last = count
                .value()
                .checked_sub(1)
                .and_then(|v| NasCount::from_value(v).ok());
            same(
                "verified COUNT",
                verify_eps_service_request(&keys, last, &m).map_err(err)?,
                count,
            )
        });
    }
    s
}

// ---------------------------------------------------------------- AKMA

pub(super) fn akma() -> Suite {
    use sec_5gs::{
        Supi,
        akma::{AKid, ATid, UaProtocol, a_tid, af_id, derive_anchor, kaf, kakma},
    };
    let mut s = Suite::new(
        "akma",
        "AKMA: KAKMA, A-TID, A-KID (CBOR), KAF with the KDF strings",
        "oracle tools/gen_akma_vectors.py",
    );
    let d = doc(vectors!("akma.json"));
    for (i, c) in cases(&d, "cases").into_iter().enumerate() {
        s.check(
            format!(
                "AKMA {i} ({} {})",
                text(c, "supi").unwrap_or("?"),
                text(c, "ua").unwrap_or("?")
            ),
            || {
                let kausf = Kausf::new(h32(c, "kausf")?);
                let supi = Supi::parse(text(c, "supi")?).map_err(err)?;
                same_hex(
                    "S of KAKMA",
                    &sec_5gs::akma::kakma_input(&supi).s().map_err(err)?,
                    text(c, "s_kakma")?,
                )?;
                same(
                    "KAKMA",
                    kakma(&kausf, &supi).to_hex().as_str(),
                    text(c, "kakma")?,
                )?;
                same(
                    "A-TID",
                    a_tid(&kausf, &supi).to_hex().as_str(),
                    text(c, "a_tid")?,
                )?;
                let ua = UaProtocol::parse(text(c, "ua")?).map_err(err)?;
                let afid = af_id(text(c, "fqdn")?, ua);
                same_hex("AF_ID", &afid, text(c, "af_id")?)?;
                let m = derive_anchor(&kausf, &supi, text(c, "rid")?, text(c, "hplmn")?);
                same(
                    "KAF",
                    kaf(&m.kakma, &afid).to_hex().as_str(),
                    text(c, "kaf")?,
                )?;
                same_hex("A-KID", &m.a_kid.to_cbor(), text(c, "a_kid_cbor")?)?;
                same(
                    "A-KID parsed",
                    AKid::from_cbor(&bytes(c, "a_kid_cbor")?).map_err(err)?,
                    m.a_kid,
                )
            },
        );
    }
    for (i, c) in cases(&d, "cbor").into_iter().enumerate() {
        s.check(
            format!(
                "A-KID CBOR {i} (RID of {} octets)",
                text(c, "rid").map_or(0, str::len)
            ),
            || {
                let k = AKid {
                    rid: text(c, "rid")?.to_owned(),
                    a_tid: ATid(arr(c, "a_tid")?),
                    hplmn_id: text(c, "hplmn")?.to_owned(),
                };
                same_hex("CBOR", &k.to_cbor(), text(c, "cbor")?)?;
                same(
                    "parsed",
                    AKid::from_cbor(&bytes(c, "cbor")?).map_err(err)?,
                    k,
                )
            },
        );
    }
    s
}
