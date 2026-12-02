//! Suites for the AKA core, the ciphers and EAP-AKA'.

use sec_5gs::{
    SnName, Supi,
    eap_aka_prime::{AusfEvent, EapAusf},
};
use sec_aka::{
    keccak::{STATE_BYTES, keccak_f1600},
    milenage::{Milenage, derive_opc},
    tuak::{Top, Tuak, TuakConfig, derive_topc},
};
use sec_ciphers::{CipherAlg, Direction, IntegrityAlg, Params, cipher, mac, verify_mac};
use sec_core::{Autn, Fc, Key128, Rand, hex, kdf::build_s};
use sec_eps::{
    eap::{self, Attribute, Code, subtype},
    eap_aka_prime::{AvPrime, Server, ServerEvent, derive_keys},
    keys::{Ck, Ik},
    non3gpp::{ck_ik_prime, emergency_msk, wlcp_key},
};
use serde_json::Value;

use super::{Suite, arr, bytes, cases, doc, err, num, same, same_hex, text, vectors};

pub(super) fn kdf() -> Suite {
    kdf_with(&doc(vectors!("kdf.json")))
}

/// The KDF suite over the given vector document (the tests feed it a corrupted one to prove that a mismatch is reported).
pub(super) fn kdf_with(d: &Value) -> Suite {
    let mut s = Suite::new(
        "kdf",
        "TS 33.220 B.2.0 KDF: S string and HMAC-SHA-256 output",
        "oracle tools/gen_kdf_vectors.py",
    );
    for c in cases(d, "cases") {
        s.check(text(c, "name").unwrap_or("?"), || {
            let key = bytes(c, "key")?;
            let fc = Fc::from_octets(&bytes(c, "fc")?).map_err(err)?;
            let params: Vec<Vec<u8>> = c["params"]
                .as_array()
                .ok_or("params")?
                .iter()
                .map(|p| hex::decode(p.as_str().unwrap_or("")).map_err(err))
                .collect::<Result<_, _>>()?;
            let refs: Vec<&[u8]> = params.iter().map(Vec::as_slice).collect();
            same_hex("S", &build_s(fc, &refs).map_err(err)?, text(c, "s")?)?;
            same_hex(
                "output",
                sec_core::kdf(&key, fc, &refs).map_err(err)?.expose(),
                text(c, "out")?,
            )
        });
    }
    s
}

pub(super) fn milenage() -> Suite {
    let mut s = Suite::new(
        "milenage",
        "MILENAGE f1, f1*, f2-f5, f5*, OPc",
        "spec TS 35.207 / 35.208 test sets",
    );
    let d = doc(vectors!("milenage.json"));
    for c in cases(&d, "cases") {
        s.check(text(c, "name").unwrap_or("?"), || {
            let k = Key128::new(arr(c, "k")?);
            let op = Key128::new(arr(c, "op")?);
            let (rand, sqn, amf) = (
                Rand(arr(c, "rand")?),
                arr::<6>(c, "sqn")?,
                arr::<2>(c, "amf")?,
            );
            let opc = derive_opc(&k, &op);
            same_hex("OPc", opc.expose(), text(c, "opc")?)?;
            for m in [Milenage::new(&k, &opc), Milenage::from_op(&k, &op)] {
                same_hex("f1", &m.f1(&rand, &sqn, &amf), text(c, "f1")?)?;
                same_hex("f1*", &m.f1_star(&rand, &sqn, &amf), text(c, "f1_star")?)?;
                let r = m.f2345(&rand);
                same_hex("f2", r.res.as_bytes(), text(c, "f2")?)?;
                same_hex("f3", r.ck.expose(), text(c, "f3")?)?;
                same_hex("f4", r.ik.expose(), text(c, "f4")?)?;
                same_hex("f5", &r.ak, text(c, "f5")?)?;
                same_hex("f5*", &m.f5_star(&rand), text(c, "f5_star")?)?;
            }
            Ok(())
        });
    }
    s
}

fn tuak_config(c: &Value) -> Result<TuakConfig, String> {
    let bits = |n: &str| num(c, n).map(|v| v as usize / 8);
    Ok(TuakConfig {
        k_len: bits("k_bits")?,
        mac_len: bits("mac_bits")?,
        res_len: bits("res_bits")?,
        ck_len: bits("ck_bits")?,
        ik_len: bits("ik_bits")?,
        iterations: num(c, "iterations")? as u32,
    })
}

pub(super) fn tuak() -> Suite {
    let mut s = Suite::new(
        "tuak",
        "Keccak-f[1600] and TUAK f1-f5*, TOPc",
        "spec TS 35.233 test sets",
    );
    let d = doc(vectors!("tuak.json"));
    for c in cases(&d, "keccak") {
        s.check(format!("keccak {}", text(c, "name").unwrap_or("?")), || {
            let mut st: [u8; STATE_BYTES] = arr(c, "in")?;
            keccak_f1600(&mut st, 1);
            same_hex("state", &st, text(c, "out")?)
        });
    }
    for c in cases(&d, "tuak") {
        s.check(format!("tuak {}", text(c, "name").unwrap_or("?")), || {
            let cfg = tuak_config(c)?;
            let k = bytes(c, "k")?;
            let top = Top::new(arr(c, "top")?);
            let (rand, sqn, amf) = (
                Rand(arr(c, "rand")?),
                arr::<6>(c, "sqn")?,
                arr::<2>(c, "amf")?,
            );
            let topc = derive_topc(&k, &top, cfg.iterations).map_err(err)?;
            same_hex("TOPc", topc.expose(), text(c, "topc")?)?;
            for t in [
                Tuak::from_top(&k, &top, cfg).map_err(err)?,
                Tuak::new(&k, &topc, cfg).map_err(err)?,
            ] {
                same_hex("f1", &t.f1(&rand, &sqn, &amf), text(c, "f1")?)?;
                same_hex("f1*", &t.f1_star(&rand, &sqn, &amf), text(c, "f1_star")?)?;
                let o = t.f2345(&rand);
                same_hex("f2", &o.res, text(c, "f2")?)?;
                same_hex("f3", &o.ck, text(c, "f3")?)?;
                same_hex("f4", &o.ik, text(c, "f4")?)?;
                same_hex("f5", &o.ak, text(c, "f5")?)?;
                same_hex("f5*", &t.f5_star(&rand), text(c, "f5_star")?)?;
            }
            Ok(())
        });
    }
    s
}

fn cipher_params(v: &Value) -> Result<Params, String> {
    Params::new(
        u32::from_be_bytes(arr(v, "count")?),
        num(v, "bearer")? as u8,
        Direction::from_bit(num(v, "direction")? as u8),
    )
    .map_err(err)
}

pub(super) fn ciphers() -> Suite {
    let mut s = Suite::new(
        "ciphers",
        "128-EEA2/NEA2 and 128-EIA2/NIA2 (AES); 128-EIA1 needs SNOW 3G",
        "spec TS 33.401 Annex C (= TS 33.501 D.4)",
    );
    let d = doc(vectors!("ciphers.json"));
    for v in cases(&d, "eea2") {
        s.check(format!("EEA2 {}", text(v, "id").unwrap_or("?")), || {
            let (k, p) = (Key128::new(arr(v, "key")?), cipher_params(v)?);
            let bits = num(v, "bits")? as usize;
            let mut buf = bytes(v, "plaintext")?;
            cipher(CipherAlg::Aes, &k, &p, &mut buf, bits).map_err(err)?;
            same_hex("ciphertext", &buf, text(v, "ciphertext")?)?;
            cipher(CipherAlg::Aes, &k, &p, &mut buf, bits).map_err(err)?;
            same_hex("deciphered", &buf, text(v, "plaintext")?)
        });
    }
    for v in cases(&d, "eia2") {
        s.check(format!("EIA2 {}", text(v, "id").unwrap_or("?")), || {
            let (k, p) = (Key128::new(arr(v, "key")?), cipher_params(v)?);
            let bits = num(v, "bits")? as usize;
            let msg = bytes(v, "message")?;
            let want: [u8; 4] = arr(v, "mac")?;
            same_hex(
                "MAC",
                &mac(IntegrityAlg::Aes, &k, &p, &msg, bits).map_err(err)?,
                text(v, "mac")?,
            )?;
            same(
                "verify_mac accepts it",
                verify_mac(IntegrityAlg::Aes, &k, &p, &msg, bits, &want).map_err(err)?,
                true,
            )?;
            let mut bad = want;
            bad[3] ^= 1;
            same(
                "verify_mac rejects a flipped bit",
                verify_mac(IntegrityAlg::Aes, &k, &p, &msg, bits, &bad).map_err(err)?,
                false,
            )
        });
    }
    for v in cases(&d, "eia1") {
        s.skip(
            format!("EIA1 {}", text(v, "id").unwrap_or("?")),
            "needs SNOW 3G (ETSI SAGE document not supplied)",
        );
    }
    s
}

fn prime_keys(
    c: &Value,
    network_name: &[u8],
    identity: &[u8],
) -> Result<(Ck, Ik, sec_eps::eap_aka_prime::Keys, [u8; 16]), String> {
    let autn: [u8; 16] = arr(c, "autn")?;
    let (ck, ik) = ck_ik_prime(
        &Ck::new(arr(c, "ck")?),
        &Ik::new(arr(c, "ik")?),
        network_name,
        &autn[..6].try_into().map_err(|_| "AUTN")?,
    );
    same_hex("CK'", ck.expose(), text(c, "ck_prime")?)?;
    same_hex("IK'", ik.expose(), text(c, "ik_prime")?)?;
    let keys = derive_keys(&ck, &ik, identity);
    for (name, got) in [
        ("K_encr", keys.k_encr.expose().as_slice()),
        ("K_aut", keys.k_aut.expose()),
        ("K_re", keys.k_re.expose()),
        ("MSK", keys.msk.expose()),
        ("EMSK", keys.emsk.expose()),
    ] {
        same_hex(name, got, text(c, &name.to_ascii_lowercase())?)?;
    }
    Ok((ck, ik, keys, autn))
}

pub(super) fn eap_rfc() -> Suite {
    let mut s = Suite::new(
        "eap-rfc",
        "EAP-AKA' CK', IK', K_encr, K_aut, K_re, MSK, EMSK",
        "spec RFC 5448 Appendix C",
    );
    let d = doc(vectors!("eap_aka_prime_rfc.json"));
    for c in cases(&d, "cases") {
        s.check(format!("RFC 5448 {}", text(c, "id").unwrap_or("?")), || {
            prime_keys(
                c,
                text(c, "network_name")?.as_bytes(),
                text(c, "identity")?.as_bytes(),
            )
            .map(|_| ())
        });
    }
    s
}

pub(super) fn eap_oracle() -> Suite {
    let mut s = Suite::new(
        "eap",
        "EAP-AKA': keys, exact Challenge request and response (AT_MAC), server and 5G AUSF verdicts, KAUSF, KSEAF, WLCP key, emergency MSK",
        "oracle tools/gen_eap_vectors.py",
    );
    let d = doc(vectors!("eap_aka_prime.json"));
    for c in cases(&d, "cases") {
        s.check(text(c, "name").unwrap_or("?").to_owned(), || {
            let nn = text(c, "network_name")?;
            let identity = text(c, "identity")?;
            let ident = num(c, "identifier")? as u8;
            let (ck, ik, keys, autn) = prime_keys(c, nn.as_bytes(), identity.as_bytes())?;
            let res = bytes(c, "res")?;
            let av = AvPrime {
                rand: Rand(arr(c, "rand")?),
                autn: Autn(autn),
                xres: sec_aka::Res::new(&res).map_err(err)?,
                ck_prime: ck,
                ik_prime: ik,
            };
            let response = bytes(c, "response")?;
            if text(c, "generation")? == "4g" {
                let (mut server, request) =
                    Server::challenge(av, nn.as_bytes(), identity.as_bytes(), ident, &[1])
                        .map_err(err)?;
                same_hex("request", &request, text(c, "request")?)?;
                // the response built with the codec equals the oracle's
                let mut resp = eap::AkaPacket {
                    code: Code::Response,
                    identifier: ident,
                    eap_type: eap::TYPE_AKA_PRIME,
                    subtype: subtype::CHALLENGE,
                    attributes: vec![
                        Attribute::res(&res).map_err(err)?,
                        Attribute::mac_placeholder(),
                    ],
                }
                .encode()
                .map_err(err)?;
                eap::fill_mac(&mut resp, keys.k_aut.expose(), &[]).map_err(err)?;
                same_hex("response", &resp, text(c, "response")?)?;
                let ServerEvent::Success { keys: got, .. } =
                    server.handle(&response).map_err(err)?
                else {
                    return Err("the server rejected the oracle's response".into());
                };
                same("server EMSK", got.emsk.to_hex(), keys.emsk.to_hex())?;
                same_hex(
                    "WLCP key",
                    wlcp_key(&keys.emsk).expose(),
                    text(c, "wlcp_key")?,
                )?;
                same_hex(
                    "emergency MSK",
                    emergency_msk(&bytes(c, "emergency_imei")?).expose(),
                    text(c, "emergency_msk")?,
                )
            } else {
                let snn = SnName::parse(nn).map_err(err)?;
                let supi = Supi::parse(identity).map_err(err)?;
                let (mut ausf, request) = EapAusf::start(av, &snn, &supi, ident).map_err(err)?;
                same_hex("request", &request, text(c, "request")?)?;
                let AusfEvent::Success { confirmed, .. } = ausf.handle(&response).map_err(err)?
                else {
                    return Err("the AUSF rejected the oracle's response".into());
                };
                same_hex("KAUSF", confirmed.kausf.expose(), text(c, "kausf")?)?;
                same_hex("KSEAF", confirmed.kseaf.expose(), text(c, "kseaf")?)
            }
        });
    }
    s
}
