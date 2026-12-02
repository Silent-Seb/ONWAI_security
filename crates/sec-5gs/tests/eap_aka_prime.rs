//! 5G EAP-AKA' (TS 33.501 clause 6.1.3.1 and Annex F): UE and AUSF agree on KAUSF, KSEAF and KAMF, the profile rules (serving
//! network name, SUPI identity, top 256 bits of EMSK), the failure branches, and the independent oracle's 5G cases.

use sec_5gs::{
    SnName, Supi,
    aka5g::Seaf,
    annex_a::Abba,
    eap_aka_prime::{
        AusfEvent, EapAusf, EapUe, UeAction, UeError, UeFinal, generate_av_prime,
        identity_for_key_derivation, kausf_from_emsk,
    },
    keys::{Kausf, Kseaf},
};
use sec_aka::{
    auc::Auc,
    milenage::{Milenage, Opc},
    sqn::{ArraySqnPolicy, SqnCheck, SqnPolicy},
};
use sec_core::{Autn, Key128, Plmn, Rand, hex};
use sec_eps::{
    eap::{Eap, subtype},
    eap_aka_prime::{AvPrime, Emsk, FailureReason, derive_keys},
    keys::{Ck, Ik},
};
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

fn auc() -> Auc<Milenage> {
    Auc::new(Milenage::new(&k(), &opc()))
}
fn ue(snn: SnName) -> EapUe<Milenage, ArraySqnPolicy> {
    EapUe::new(
        Milenage::new(&k(), &opc()),
        ArraySqnPolicy::profile(),
        supi(),
        snn,
    )
}
fn start(sqn: &[u8; 6]) -> (EapAusf, Vec<u8>) {
    let av = generate_av_prime(&auc(), &snn(), &rand(), sqn, &[0, 0]);
    EapAusf::start(av, &snn(), &supi(), 1).unwrap()
}

#[test]
fn ue_and_ausf_agree_on_every_key_down_to_kamf() {
    let (mut ausf, request) = start(&SQN);
    let mut ue = ue(snn());
    let UeAction::Respond(response) = ue.handle_request(&request).unwrap() else {
        panic!("UE did not answer the challenge");
    };
    let AusfEvent::Success {
        eap_success,
        confirmed: net,
    } = ausf.handle(&response).unwrap()
    else {
        panic!("AUSF rejected a valid response");
    };
    let UeFinal::Success(ue_keys) = ue.finish(&eap_success).unwrap() else {
        panic!("UE did not accept EAP-Success");
    };
    assert_eq!(net.kausf, ue_keys.kausf);
    assert_eq!(net.kseaf, ue_keys.kseaf);
    // KAUSF is the 256 most significant bits of EMSK (6.1.3.1 step 10), KSEAF follows from A.6
    assert_eq!(net.kausf.expose()[..], net.eap_keys.emsk.expose()[..32]);
    assert_eq!(net.kseaf, sec_5gs::annex_a::kseaf(&net.kausf, &snn()));
    // SEAF and UE derive the same KAMF from KSEAF, ABBA and SUPI
    let abba = Abba::default();
    let kamf_net = Seaf::derive_kamf(net.kseaf.clone(), &supi(), &abba);
    let kamf_ue = Seaf::derive_kamf(ue_keys.kseaf.clone(), &supi(), &abba);
    assert_eq!(kamf_net, kamf_ue);
}

#[test]
fn the_request_carries_the_serving_network_name() {
    let (_, request) = start(&SQN);
    let Eap::Aka(p) = Eap::parse(&request).unwrap() else {
        panic!()
    };
    assert_eq!(
        p.kdf_input().unwrap().unwrap(),
        b"5G:mnc001.mcc001.3gppnetwork.org"
    );
    assert_eq!(p.kdfs().unwrap(), [1]);
}

#[test]
fn the_key_derivation_identity_is_the_supi_not_the_eap_identity() {
    // Annex F.3: IMSI digits without the "0" of RFC 5448, NAI as is
    assert_eq!(identity_for_key_derivation(&supi()), b"001010000000001");
    assert_eq!(
        identity_for_key_derivation(&Supi::nai("user@example.com").unwrap()),
        b"user@example.com"
    );
    // a UE holding another SUPI derives other keys and the AT_MAC check fails
    let (_, request) = start(&SQN);
    let mut other = EapUe::new(
        Milenage::new(&k(), &opc()),
        ArraySqnPolicy::profile(),
        Supi::imsi("001010000000002").unwrap(),
        snn(),
    );
    let UeAction::Error { kind, .. } = other.handle_request(&request).unwrap() else {
        panic!()
    };
    assert_eq!(kind, UeError::ClientError("invalid AT_MAC"));
}

#[test]
fn a_ue_in_another_serving_network_rejects_the_autn() {
    let (_, request) = start(&SQN);
    let other = SnName::from_plmn(&Plmn::new("001", "02").unwrap());
    let mut ue = ue(other);
    let UeAction::Error { kind, response } = ue.handle_request(&request).unwrap() else {
        panic!()
    };
    assert_eq!(kind, UeError::AuthenticationReject);
    let Eap::Aka(p) = Eap::parse(&response).unwrap() else {
        panic!()
    };
    assert_eq!(p.subtype, subtype::AUTHENTICATION_REJECT);
    // an EAP-Failure ends the exchange at the UE without keys
    let failure = Eap::Failure { identifier: 1 }.encode().unwrap();
    assert!(matches!(ue.finish(&failure).unwrap(), UeFinal::Failure));
}

#[test]
fn the_ue_rejects_a_challenge_without_the_separation_bit() {
    let q = auc().generate(&rand(), &SQN, &[0, 0]); // no separation bit
    let av = sec_eps::eap_aka_prime::transform(q, snn().as_bytes());
    let (_, request) = EapAusf::start(av, &snn(), &supi(), 1).unwrap();
    let UeAction::Error { kind, .. } = ue(snn()).handle_request(&request).unwrap() else {
        panic!()
    };
    assert_eq!(kind, UeError::AuthenticationReject);
}

#[test]
fn a_forged_response_releases_no_key() {
    let (mut ausf, request) = start(&SQN);
    let mut ue = ue(snn());
    let UeAction::Respond(mut response) = ue.handle_request(&request).unwrap() else {
        panic!()
    };
    let n = response.len();
    response[n - 1] ^= 1; // inside AT_MAC
    let AusfEvent::Notify { reason, .. } = ausf.handle(&response).unwrap() else {
        panic!()
    };
    assert_eq!(reason, FailureReason::BadMac);
}

#[test]
fn eap_success_without_an_answered_challenge_is_discarded_by_the_ue() {
    let mut ue = ue(snn());
    let success = Eap::Success { identifier: 1 }.encode().unwrap();
    assert!(matches!(ue.finish(&success).unwrap(), UeFinal::Discard));
}

struct Stale;
impl SqnPolicy for Stale {
    fn check_and_accept(&mut self, _: u64) -> SqnCheck {
        SqnCheck::Stale
    }
    fn sqn_ms(&self) -> u64 {
        0x20
    }
}

#[test]
fn synchronisation_failure_and_recovery() {
    let (mut ausf, request) = start(&SQN);
    let mut stale = EapUe::new(Milenage::new(&k(), &opc()), Stale, supi(), snn());
    let UeAction::Error { response, kind } = stale.handle_request(&request).unwrap() else {
        panic!()
    };
    let UeError::SynchronizationFailure(auts) = kind else {
        panic!("{kind:?}")
    };
    let AusfEvent::SynchronizationFailure(got) = ausf.handle(&response).unwrap() else {
        panic!()
    };
    assert_eq!(got, auts);
    // home network: verify AUTS, continue from SQNMS, new AV' for the same RAND is not allowed in practice, so use a new one
    let sqn_ms = auc().resync(&rand(), &got).unwrap();
    assert_eq!(sqn_ms, SQN);
    let next = [0, 0, 0, 0, 0, 0x40];
    let rand2 = Rand::from_hex("11111111111111111111111111111111").unwrap();
    let av = generate_av_prime(&auc(), &snn(), &rand2, &next, &[0, 0]);
    let (mut ausf2, req2) = EapAusf::start(av, &snn(), &supi(), 2).unwrap();
    let mut fresh = ue(snn());
    let UeAction::Respond(r2) = fresh.handle_request(&req2).unwrap() else {
        panic!()
    };
    assert!(matches!(
        ausf2.handle(&r2).unwrap(),
        AusfEvent::Success { .. }
    ));
}

#[test]
fn emsk_to_kausf_for_other_eap_methods() {
    // EAP-TLS and every other EAP method that yields a 512-bit EMSK: KAUSF = the first 256 bits
    let mut raw = [0u8; 64];
    for (i, b) in raw.iter_mut().enumerate() {
        *b = i as u8;
    }
    let kausf = kausf_from_emsk(&Emsk::new(raw));
    assert_eq!(kausf.expose()[..], raw[..32]);
    assert_eq!(kausf, Kausf::new(raw[..32].try_into().unwrap()));
    // and KSEAF from it is the A.6 output
    let kseaf: Kseaf = sec_5gs::annex_a::kseaf(&kausf, &snn());
    assert_eq!(kseaf.expose().len(), 32);
}

#[test]
fn oracle_5g_cases_through_the_5g_roles() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/eap_aka_prime.json"
    );
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let mut n = 0;
    for c in doc["cases"].as_array().unwrap() {
        if c["generation"] != "5g" {
            continue;
        }
        n += 1;
        let name = c["name"].as_str().unwrap();
        let h = |f: &str| hex::decode(c[f].as_str().unwrap()).unwrap();
        let a16 = |f: &str| -> [u8; 16] { h(f).try_into().unwrap() };
        let snn = SnName::parse(c["network_name"].as_str().unwrap()).unwrap();
        let supi = Supi::parse(c["identity"].as_str().unwrap()).unwrap();
        let autn = a16("autn");
        let (ck_p, ik_p) = sec_eps::non3gpp::ck_ik_prime(
            &Ck::new(a16("ck")),
            &Ik::new(a16("ik")),
            snn.as_bytes(),
            &autn[..6].try_into().unwrap(),
        );
        assert_eq!(
            derive_keys(&ck_p, &ik_p, supi.p0()).emsk.to_hex(),
            c["emsk"].as_str().unwrap()
        );
        let av = AvPrime {
            rand: Rand(a16("rand")),
            autn: Autn(autn),
            xres: sec_aka::Res::new(&h("res")).unwrap(),
            ck_prime: ck_p,
            ik_prime: ik_p,
        };
        let ident = c["identifier"].as_u64().unwrap() as u8;
        let (mut ausf, request) = EapAusf::start(av, &snn, &supi, ident).unwrap();
        assert_eq!(
            hex::encode(&request),
            c["request"].as_str().unwrap(),
            "{name}"
        );
        let AusfEvent::Success { confirmed, .. } = ausf.handle(&h("response")).unwrap() else {
            panic!("{name}");
        };
        assert_eq!(
            confirmed.kausf.to_hex(),
            c["kausf"].as_str().unwrap(),
            "{name} KAUSF"
        );
        assert_eq!(
            confirmed.kseaf.to_hex(),
            c["kseaf"].as_str().unwrap(),
            "{name} KSEAF"
        );
    }
    assert_eq!(n, 4);
}

#[test]
fn debug_output_hides_keys() {
    let (ausf, _) = start(&SQN);
    assert_eq!(
        format!("{ausf:?}"),
        "EapAusf { server: Server(id: 1, ****), snn: SnName(5G:mnc001.mcc001.3gppnetwork.org) }"
    );
    let u = ue(snn());
    assert_eq!(format!("{u:?}"), "EapUe(****)");
}
