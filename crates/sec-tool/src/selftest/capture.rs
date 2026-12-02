//! The check against a foreign implementation: a real N2 capture (a UE simulator and a 5G core AMF, `tests/data/5g_attach.pcap`, published by its
//! owner) whose authentication and NAS protection were produced by other software.
//!
//! * the AUTN of the Authentication request verifies with the lab network's test subscriber under our Milenage (TS 35.206),
//! * the RES* the UE returned equals our RES* (TS 33.501 A.4),
//! * KAUSF, KSEAF and KAMF follow (A.2, A.6, A.7) and the NAS keys with the algorithms of the SECURITY MODE COMMAND (A.8),
//! * with them the MAC of every protected NAS message verifies (NIA2, COUNT handling) and the ciphered ones decipher to well-formed messages (NEA2).
//!
//! Only built with the `pcap-ngap` feature (the NGAP codec is needed to find the NAS-PDUs).

use sec_5gs::{
    SnName, Supi,
    annex_a::{Abba, kamf, kausf, kseaf, res_star},
    keys::{Ck, Ik, Kamf},
};
use sec_aka::milenage::{Milenage, Opc};
use sec_core::{Autn, Key128, Plmn, Rand, hex};
use subtle::ConstantTimeEq;

use super::{Suite, err, same, same_hex};
use crate::pcap::{Capture, KeyConfig, Outcome, analyse};

const CAPTURE: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/data/5g_attach.pcap"
));
// the lab network's test subscriber (PLMN 999/70, a well-known default test SIM of public simulators)
const K: &str = "465b5ce8b199b49faa5f0a2ee238a6bc";
const OPC: &str = "e8ed289deba952e4283b54e88e6183ca";
const SUPI: &str = "999700000000001";

pub(super) fn foreign_capture() -> Suite {
    let mut s = Suite::new(
        "foreign-capture",
        "a real N2 capture from other software: AUTN, RES*, KAMF, NAS MACs and deciphering",
        "capture tests/data/5g_attach.pcap (UE simulator and 5G core AMF, published by its owner)",
    );
    // the plain Authentication request and response of the capture
    let mut cap = match Capture::parse(CAPTURE) {
        Ok(c) => c,
        Err(e) => {
            s.check("read the capture", || Err(err(e)));
            return s;
        }
    };
    let (_, findings) = analyse(&mut cap, &KeyConfig::default(), false);
    let plain = |ty: u8| {
        findings
            .iter()
            .find_map(|f| f.plain.as_ref().filter(|p| p.get(2) == Some(&ty)).cloned())
    };
    let (request, response) = (plain(0x56), plain(0x57));
    let mut kamf_value: Option<Kamf> = None;
    s.check(
        "Authentication request: AUTN verifies (Milenage, TS 35.206)",
        || {
            let r = request
                .as_ref()
                .ok_or("no Authentication request in the capture")?;
            // 7E 00 56 | ngKSI | ABBA length, ABBA | 21 RAND (16) | 20 10 AUTN (16)
            let abba_len = usize::from(r[4]);
            let rand_at = 5 + abba_len;
            let (rand, autn) = (
                Rand(
                    r[rand_at + 1..rand_at + 17]
                        .try_into()
                        .map_err(|_| "RAND")?,
                ),
                Autn(
                    r[rand_at + 19..rand_at + 35]
                        .try_into()
                        .map_err(|_| "AUTN")?,
                ),
            );
            let m = Milenage::new(
                &Key128::from_hex(K, "K").map_err(err)?,
                &Opc::new(hex::decode_array::<16>(OPC, "OPc").map_err(err)?),
            );
            let out = m.f2345(&rand);
            let sqn_xor_ak: [u8; 6] = autn.0[..6].try_into().map_err(|_| "SQN")?;
            let sqn: [u8; 6] = core::array::from_fn(|i| sqn_xor_ak[i] ^ out.ak[i]);
            let xmac = m.f1(&rand, &sqn, &[autn.0[6], autn.0[7]]);
            same("MAC-A", bool::from(xmac.ct_eq(&autn.0[8..16])), true)?;
            // RES* of the UE (7E 00 57, then IE 2D, length 10, RES*)
            let resp = response
                .as_ref()
                .ok_or("no Authentication response in the capture")?;
            let plmn = Plmn::new("999", "70").map_err(err)?;
            let snn = SnName::from_plmn(&plmn);
            let (ck, ik) = (Ck::new(*out.ck.expose()), Ik::new(*out.ik.expose()));
            let rs = res_star(&ck, &ik, &snn, &rand.0, out.res.as_bytes()).map_err(err)?;
            same_hex(
                "RES* (the UE's)",
                rs.0.as_slice(),
                &hex::encode(&resp[5..21]),
            )?;
            let ausf = kausf(&ck, &ik, &snn, &sqn_xor_ak);
            let seaf = kseaf(&ausf, &snn);
            kamf_value = Some(kamf(
                &seaf,
                &Supi::parse(SUPI).map_err(err)?,
                &Abba(r[5..5 + abba_len].to_vec()),
            ));
            Ok(())
        },
    );
    s.check("NAS MACs verify and every protected message deciphers (NIA2, NEA2)", || {
        let kamf = kamf_value.as_ref().ok_or("no KAMF (the authentication check failed)")?;
        let keys = KeyConfig::parse(&format!("[[context]]\nkamf = \"{}\"\n", kamf.to_hex())).map_err(err)?;
        let mut c = Capture::parse(CAPTURE).map_err(err)?;
        let (counts, found) = analyse(&mut c, &keys, true);
        same("protected NAS-PDUs verified", (counts.verified, counts.mac_failed), (7, 0))?;
        let names: Vec<_> = found
            .iter()
            .filter(|f| matches!(f.outcome, Outcome::Verified { .. }))
            .map(|f| sec_nas::names::describe_5gs(f.plain.as_deref().unwrap_or_default()))
            .collect();
        same("messages", names.join(", "), "5GMM Security mode command, 5GMM Security mode complete, 5GMM Registration accept, 5GMM Registration complete, 5GMM UL NAS transport, 5GMM Configuration update command, 5GMM DL NAS transport".to_owned())
    });
    s
}
