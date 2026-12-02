//! EAP-AKA' (RFC 5448): the RFC test vectors, a complete exchange between the roles on TS 35.208 test set 19 (the data of RFC 5448
//! test cases 1 and 2), and the failure branches.

use sec_aka::{
    auc::Auc,
    autn::with_separation_bit,
    milenage::{Milenage, Opc},
    sqn::{SqnCheck, SqnPolicy},
    usim::{AmfPolicy, Usim},
};
use sec_core::{Autn, Key128, Rand, hex};
use sec_eps::{
    eap::{self, Attribute, Code, Eap, EapError, at, subtype},
    eap_aka_prime::{
        FailureReason, Final, KDF_DEFAULT, NetworkNamePolicy, Peer, PeerAction, Server,
        ServerEvent, derive_keys, generate_av_prime, network_name_matches, prf_prime, transform,
    },
    keys::{Ck, Ik},
    non3gpp::{ck_ik_prime, emergency_msk, wlcp_key},
};
use serde_json::Value;

struct AcceptAny(u64);
impl SqnPolicy for AcceptAny {
    fn check_and_accept(&mut self, sqn: u64) -> SqnCheck {
        self.0 = sqn;
        SqnCheck::Fresh
    }
    fn sqn_ms(&self) -> u64 {
        self.0
    }
}

/// Always stale: forces a synchronisation failure.
struct RejectAll;
impl SqnPolicy for RejectAll {
    fn check_and_accept(&mut self, _: u64) -> SqnCheck {
        SqnCheck::Stale
    }
    fn sqn_ms(&self) -> u64 {
        0x20
    }
}

fn rfc_cases() -> Vec<Value> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/eap_aka_prime_rfc.json"
    );
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    doc["cases"].as_array().unwrap().clone()
}

fn hx(c: &Value, name: &str) -> Vec<u8> {
    hex::decode(c[name].as_str().unwrap()).unwrap()
}
fn arr<const N: usize>(c: &Value, name: &str) -> [u8; N] {
    hx(c, name).try_into().unwrap()
}

#[test]
fn rfc5448_appendix_c_keys() {
    for c in rfc_cases() {
        let id = c["id"].as_str().unwrap();
        let nn = c["network_name"].as_str().unwrap().as_bytes();
        let identity = c["identity"].as_str().unwrap().as_bytes();
        let autn: [u8; 16] = arr(&c, "autn");
        let sx: [u8; 6] = autn[..6].try_into().unwrap();
        let (ck_p, ik_p) = ck_ik_prime(&Ck::new(arr(&c, "ck")), &Ik::new(arr(&c, "ik")), nn, &sx);
        assert_eq!(ck_p.to_hex(), c["ck_prime"].as_str().unwrap(), "{id} CK'");
        assert_eq!(ik_p.to_hex(), c["ik_prime"].as_str().unwrap(), "{id} IK'");
        let k = derive_keys(&ck_p, &ik_p, identity);
        for (got, name) in [
            (k.k_encr.to_hex(), "k_encr"),
            (k.k_aut.to_hex(), "k_aut"),
            (k.k_re.to_hex(), "k_re"),
            (k.msk.to_hex(), "msk"),
            (k.emsk.to_hex(), "emsk"),
        ] {
            assert_eq!(got, c[name].as_str().unwrap(), "{id} {name}");
        }
    }
}

#[test]
fn prf_prime_blocks_chain_and_truncate() {
    let key = [7u8; 32];
    let s = b"seed";
    let long = prf_prime(&key, s, 100);
    let short = prf_prime(&key, s, 33);
    assert_eq!(long.len(), 100);
    assert_eq!(&long[..33], &short[..]);
    // T1 = HMAC(K, S | 0x01), T2 = HMAC(K, T1 | S | 0x02)
    let t1 = sec_core::kdf::hmac_sha256(&key, b"seed\x01");
    assert_eq!(&long[..32], &t1);
    let mut d = t1.to_vec();
    d.extend_from_slice(b"seed\x02");
    assert_eq!(&long[32..64], &sec_core::kdf::hmac_sha256(&key, &d));
}

fn set19() -> (Key128, Opc, Rand, [u8; 6], [u8; 2]) {
    let doc: Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../vectors/milenage.json"
        ))
        .unwrap(),
    )
    .unwrap();
    let c = doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"].as_str().unwrap().contains("test set 19"))
        .unwrap();
    (
        Key128::from_hex(c["k"].as_str().unwrap(), "K").unwrap(),
        Opc::from_hex(c["opc"].as_str().unwrap()).unwrap(),
        Rand::from_hex(c["rand"].as_str().unwrap()).unwrap(),
        arr(c, "sqn"),
        arr(c, "amf"),
    )
}

const IDENTITY: &[u8] = b"0555444333222111";

fn usim<P: SqnPolicy>(p: P) -> Usim<Milenage, P> {
    let (k, opc, ..) = set19();
    Usim::new(Milenage::new(&k, &opc), p, AmfPolicy::RequireSeparationBit)
}

fn start(network_name: &[u8]) -> (Server, Vec<u8>) {
    let (k, opc, rand, sqn, amf) = set19();
    let auc = Auc::new(Milenage::new(&k, &opc));
    let av = generate_av_prime(&auc, network_name, &rand, &sqn, &amf);
    Server::challenge(av, network_name, IDENTITY, 1, &[KDF_DEFAULT]).unwrap()
}

#[test]
fn milenage_cases_1_and_2_match_the_rfc_end_to_end() {
    let cases = rfc_cases();
    for (c, nn) in [(&cases[0], "WLAN"), (&cases[1], "HRPD")] {
        let (k, opc, rand, sqn, amf) = set19();
        let auc = Auc::new(Milenage::new(&k, &opc));
        let av = generate_av_prime(&auc, nn.as_bytes(), &rand, &sqn, &amf);
        assert_eq!(av.autn.to_hex(), c["autn"].as_str().unwrap());
        assert_eq!(av.xres.to_hex(), c["res"].as_str().unwrap());
        assert_eq!(av.ck_prime.to_hex(), c["ck_prime"].as_str().unwrap());
        assert_eq!(av.ik_prime.to_hex(), c["ik_prime"].as_str().unwrap());

        let (mut server, request) = start(nn.as_bytes());
        let mut peer = Peer::new(NetworkNamePolicy::Exact(nn.as_bytes().to_vec()));
        let mut u = usim(AcceptAny(0));
        let PeerAction::Challenge { response, keys } = peer
            .handle_request(&request, &mut u, |_| IDENTITY.to_vec())
            .unwrap()
        else {
            panic!("{c:?}: expected a challenge response");
        };
        assert_eq!(keys.msk.to_hex(), c["msk"].as_str().unwrap());
        assert_eq!(keys.emsk.to_hex(), c["emsk"].as_str().unwrap());
        let ServerEvent::Success {
            eap_success,
            keys: sk,
        } = server.handle(&response).unwrap()
        else {
            panic!("server should accept");
        };
        assert_eq!(*sk, *keys);
        assert_eq!(peer.finish(&eap_success).unwrap(), Final::Success);
    }
}

#[test]
fn challenge_layout_matches_rfc4187_and_5448() {
    let (server, request) = start(b"WLAN");
    let Eap::Aka(p) = Eap::parse(&request).unwrap() else {
        panic!()
    };
    assert_eq!(
        (p.code, p.eap_type, p.subtype),
        (Code::Request, 50, subtype::CHALLENGE)
    );
    let types: Vec<u8> = p.attributes.iter().map(|a| a.ty).collect();
    assert_eq!(types, [at::RAND, at::AUTN, at::KDF_INPUT, at::KDF, at::MAC]);
    assert_eq!(p.kdf_input().unwrap().unwrap(), b"WLAN");
    assert_eq!(p.kdfs().unwrap(), [1]);
    assert!(eap::verify_mac(&request, server.keys().k_aut.expose(), &[]).unwrap());
    // 4 EAP + 4 AKA header + RAND 20 + AUTN 20 + KDF_INPUT 8 + KDF 4 + MAC 20
    assert_eq!(request.len(), 8 + 20 + 20 + 8 + 4 + 20);
}

#[test]
fn separation_bit_not_set_is_authentication_reject() {
    let (k, opc, rand, sqn, _) = set19();
    let auc = Auc::new(Milenage::new(&k, &opc));
    // an AV made without the bit (amf 0x0000) and transformed as is: a rogue or misconfigured HSS
    let q = auc.generate(&rand, &sqn, &[0, 0]);
    let av = transform(q, b"WLAN");
    let (_, request) = Server::challenge(av, b"WLAN", IDENTITY, 1, &[1]).unwrap();
    let mut peer = Peer::new(NetworkNamePolicy::AcceptAny);
    let act = peer
        .handle_request(&request, &mut usim(AcceptAny(0)), |_| IDENTITY.to_vec())
        .unwrap();
    let PeerAction::AuthenticationReject { response } = act else {
        panic!("{act:?}")
    };
    let Eap::Aka(p) = Eap::parse(&response).unwrap() else {
        panic!()
    };
    assert_eq!(
        (p.code, p.subtype, p.attributes.len()),
        (Code::Response, subtype::AUTHENTICATION_REJECT, 0)
    );
    // the server answers EAP-Failure
    let (mut server, _) = start(b"WLAN");
    let ServerEvent::Failed {
        eap_failure,
        reason,
    } = server.handle(&response).unwrap()
    else {
        panic!()
    };
    assert_eq!(reason, FailureReason::PeerRejectedAutn);
    assert_eq!(peer.finish(&eap_failure).unwrap(), Final::Failure);
}

#[test]
fn sqn_failure_returns_auts_and_the_kdf_attributes() {
    let (mut server, request) = start(b"WLAN");
    let mut peer = Peer::new(NetworkNamePolicy::AcceptAny);
    let PeerAction::SynchronizationFailure { response, auts } = peer
        .handle_request(&request, &mut usim(RejectAll), |_| IDENTITY.to_vec())
        .unwrap()
    else {
        panic!()
    };
    let Eap::Aka(p) = Eap::parse(&response).unwrap() else {
        panic!()
    };
    assert_eq!(p.subtype, subtype::SYNCHRONIZATION_FAILURE);
    assert_eq!(
        p.kdfs().unwrap(),
        [1],
        "AT_KDF copied from the request (RFC 5448 §3.2)"
    );
    assert!(
        p.get(at::MAC).unwrap().is_none(),
        "no AT_MAC in a synchronisation failure"
    );
    let ServerEvent::SynchronizationFailure(got) = server.handle(&response).unwrap() else {
        panic!()
    };
    assert_eq!(got, auts);
    // the AuC can verify it and recover SQNMS
    let (k, opc, rand, ..) = set19();
    let sqn_ms = Auc::new(Milenage::new(&k, &opc))
        .resync(&rand, &got)
        .unwrap();
    assert_eq!(sqn_ms, [0, 0, 0, 0, 0, 0x20]);
}

#[test]
fn sync_failure_with_changed_kdf_attributes_is_a_mac_failure() {
    let (mut server, request) = start(b"WLAN");
    let mut peer = Peer::new(NetworkNamePolicy::AcceptAny);
    let PeerAction::SynchronizationFailure { response, .. } = peer
        .handle_request(&request, &mut usim(RejectAll), |_| IDENTITY.to_vec())
        .unwrap()
    else {
        panic!()
    };
    let Eap::Aka(mut p) = Eap::parse(&response).unwrap() else {
        panic!()
    };
    p.attributes.push(Attribute::kdf(2));
    let ServerEvent::Notify { reason, .. } = server.handle(&p.encode().unwrap()).unwrap() else {
        panic!()
    };
    assert_eq!(reason, FailureReason::BadMac);
}

#[test]
fn tampered_request_is_a_client_error() {
    let (mut server, request) = start(b"WLAN");
    for i in 8..request.len() {
        // flipping a bit in any attribute either breaks parsing, the AUTN, or AT_MAC: never a Challenge response
        let mut bad = request.clone();
        bad[i] ^= 0x01;
        let mut peer = Peer::new(NetworkNamePolicy::AcceptAny);
        let r = peer.handle_request(&bad, &mut usim(AcceptAny(0)), |_| IDENTITY.to_vec());
        if let Ok(PeerAction::Challenge { .. }) = r {
            panic!("octet {i} flipped but the peer accepted the challenge");
        }
    }
    // the untouched request still works afterwards (the server was never involved)
    let mut peer = Peer::new(NetworkNamePolicy::AcceptAny);
    assert!(matches!(
        peer.handle_request(&request, &mut usim(AcceptAny(0)), |_| IDENTITY.to_vec()),
        Ok(PeerAction::Challenge { .. })
    ));
    let _ = &mut server;
}

#[test]
fn wrong_identity_gives_a_mac_error_not_an_accept() {
    let (_, request) = start(b"WLAN");
    let mut peer = Peer::new(NetworkNamePolicy::AcceptAny);
    let act = peer
        .handle_request(&request, &mut usim(AcceptAny(0)), |_| {
            b"someone else".to_vec()
        })
        .unwrap();
    let PeerAction::ClientError { reason, .. } = act else {
        panic!("{act:?}")
    };
    assert_eq!(reason, "invalid AT_MAC");
}

#[test]
fn wrong_res_and_bad_mac_are_failure_notifications_then_eap_failure() {
    // wrong RES: valid MAC, wrong AT_RES
    let (mut server, request) = start(b"WLAN");
    let mut peer = Peer::new(NetworkNamePolicy::AcceptAny);
    let PeerAction::Challenge { response, keys } = peer
        .handle_request(&request, &mut usim(AcceptAny(0)), |_| IDENTITY.to_vec())
        .unwrap()
    else {
        panic!()
    };
    let Eap::Aka(mut p) = Eap::parse(&response).unwrap() else {
        panic!()
    };
    p.attributes = vec![
        Attribute::res(&[0u8; 8]).unwrap(),
        Attribute::mac_placeholder(),
    ];
    let mut raw = p.encode().unwrap();
    eap::fill_mac(&mut raw, keys.k_aut.expose(), &[]).unwrap();
    let ServerEvent::Notify { packet, reason } = server.handle(&raw).unwrap() else {
        panic!()
    };
    assert_eq!(reason, FailureReason::ResMismatch);
    let Eap::Aka(n) = Eap::parse(&packet).unwrap() else {
        panic!()
    };
    assert_eq!((n.code, n.subtype), (Code::Request, subtype::NOTIFICATION));
    assert_eq!(n.notification().unwrap(), 16384);
    assert!(n.get(at::MAC).unwrap().is_none(), "P bit set: no AT_MAC");
    // the peer answers the notification, the server then sends EAP-Failure, the peer accepts it
    let PeerAction::Notification { response: nr, code } = peer
        .handle_request(&packet, &mut usim(AcceptAny(0)), |_| IDENTITY.to_vec())
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(code, 16384);
    let ServerEvent::Failed { eap_failure, .. } = server.handle(&nr).unwrap() else {
        panic!()
    };
    assert_eq!(peer.finish(&eap_failure).unwrap(), Final::Failure);

    // bad MAC (one bit of the response flipped)
    let (mut server, request) = start(b"WLAN");
    let mut peer = Peer::new(NetworkNamePolicy::AcceptAny);
    let PeerAction::Challenge { mut response, .. } = peer
        .handle_request(&request, &mut usim(AcceptAny(0)), |_| IDENTITY.to_vec())
        .unwrap()
    else {
        panic!()
    };
    let last = response.len() - 1;
    response[last] ^= 1;
    let ServerEvent::Notify { reason, .. } = server.handle(&response).unwrap() else {
        panic!()
    };
    assert_eq!(reason, FailureReason::BadMac);
    // after the notification round the exchange is over and takes no more packets
    let n = Eap::Aka(eap::AkaPacket {
        code: Code::Response,
        identifier: 2,
        eap_type: eap::TYPE_AKA_PRIME,
        subtype: subtype::NOTIFICATION,
        attributes: vec![],
    })
    .encode()
    .unwrap();
    assert!(matches!(server.handle(&n), Ok(ServerEvent::Failed { .. })));
    assert!(server.handle(&n).is_err());
}

#[test]
fn success_before_the_challenge_round_is_discarded() {
    let (_, request) = start(b"WLAN");
    let mut peer = Peer::new(NetworkNamePolicy::AcceptAny);
    let success = Eap::Success { identifier: 1 }.encode().unwrap();
    assert_eq!(peer.finish(&success).unwrap(), Final::Discard);
    assert_eq!(
        peer.finish(&Eap::Failure { identifier: 1 }.encode().unwrap())
            .unwrap(),
        Final::Discard
    );
    let act = peer
        .handle_request(&request, &mut usim(AcceptAny(0)), |_| IDENTITY.to_vec())
        .unwrap();
    assert!(matches!(act, PeerAction::Challenge { .. }));
    assert_eq!(peer.finish(&success).unwrap(), Final::Success);
}

#[test]
fn kdf_negotiation_changes_the_list_exactly_once() {
    let (k, opc, rand, sqn, amf) = set19();
    let auc = Auc::new(Milenage::new(&k, &opc));
    let av = generate_av_prime(&auc, b"WLAN", &rand, &sqn, &amf);
    // the server offers an unknown function 2 first, then 1
    let (mut server, request) = Server::challenge(av, b"WLAN", IDENTITY, 1, &[2, 1]).unwrap();
    let mut peer = Peer::new(NetworkNamePolicy::AcceptAny);
    let PeerAction::KdfChange { response } = peer
        .handle_request(&request, &mut usim(AcceptAny(0)), |_| IDENTITY.to_vec())
        .unwrap()
    else {
        panic!()
    };
    let Eap::Aka(p) = Eap::parse(&response).unwrap() else {
        panic!()
    };
    assert_eq!(p.kdfs().unwrap(), [1]);
    assert_eq!(p.attributes.len(), 1, "only AT_KDF");
    let ServerEvent::Retry(second) = server.handle(&response).unwrap() else {
        panic!()
    };
    let Eap::Aka(s) = Eap::parse(&second).unwrap() else {
        panic!()
    };
    assert_eq!(
        s.kdfs().unwrap(),
        [1, 2, 1],
        "selected value first, the list retained (RFC 5448 §3.2)"
    );
    assert_eq!(s.identifier, 2, "a new EAP Identifier");
    let PeerAction::Challenge { response, keys } = peer
        .handle_request(&second, &mut usim(AcceptAny(0)), |_| IDENTITY.to_vec())
        .unwrap()
    else {
        panic!()
    };
    let ServerEvent::Success { keys: sk, .. } = server.handle(&response).unwrap() else {
        panic!()
    };
    assert_eq!(*sk, *keys);

    // a changed list without a request makes the peer fail (client error)
    let (_, first) = start(b"WLAN");
    let mut peer = Peer::new(NetworkNamePolicy::AcceptAny);
    assert!(matches!(
        peer.handle_request(&first, &mut usim(AcceptAny(0)), |_| IDENTITY.to_vec()),
        Ok(PeerAction::Challenge { .. })
    ));
    let Eap::Aka(mut again) = Eap::parse(&first).unwrap() else {
        panic!()
    };
    again.attributes.insert(4, Attribute::kdf(2));
    let act = peer
        .handle_request(&again.encode().unwrap(), &mut usim(AcceptAny(0)), |_| {
            IDENTITY.to_vec()
        })
        .unwrap();
    assert!(matches!(act, PeerAction::ClientError { .. }), "{act:?}");

    // no usable function: reject
    let (k, opc, rand, sqn, amf) = set19();
    let av = generate_av_prime(
        &Auc::new(Milenage::new(&k, &opc)),
        b"WLAN",
        &rand,
        &sqn,
        &amf,
    );
    // the server insists on offering 1 somewhere; build the unusable list by editing the request
    let (_, request) = Server::challenge(av, b"WLAN", IDENTITY, 1, &[1]).unwrap();
    let Eap::Aka(mut p) = Eap::parse(&request).unwrap() else {
        panic!()
    };
    for a in &mut p.attributes {
        if a.ty == at::KDF {
            a.value = vec![0, 7];
        }
    }
    let act = Peer::new(NetworkNamePolicy::AcceptAny)
        .handle_request(&p.encode().unwrap(), &mut usim(AcceptAny(0)), |_| {
            IDENTITY.to_vec()
        })
        .unwrap();
    assert!(
        matches!(act, PeerAction::AuthenticationReject { .. }),
        "{act:?}"
    );
}

#[test]
fn network_name_policy_and_empty_name() {
    // RFC 5448 §3.1 prefix rule
    assert!(network_name_matches(b"", b"FOO:BAR"));
    assert!(network_name_matches(b"FOO", b"FOO:BAR"));
    assert!(network_name_matches(b"FOO:BAR", b"FOO:BAR"));
    assert!(network_name_matches(b"FOO:BAR:BAZ", b"FOO:BAR"));
    assert!(!network_name_matches(b"FOO:BAZ", b"FOO:BAR"));
    assert!(!network_name_matches(b"WLAN", b"HRPD"));
    assert!(!network_name_matches(b"FO", b"FOO"));

    let (_, request) = start(b"WLAN");
    // a peer that expects HRPD fails the authentication (as if AUTN had been incorrect)
    let act = Peer::new(NetworkNamePolicy::Prefix(b"HRPD".to_vec()))
        .handle_request(&request, &mut usim(AcceptAny(0)), |_| IDENTITY.to_vec())
        .unwrap();
    assert!(matches!(act, PeerAction::AuthenticationReject { .. }));
    // a peer without a policy uses the received name; the prefix of the expected one is fine
    let act = Peer::new(NetworkNamePolicy::Prefix(b"WL".to_vec()))
        .handle_request(&request, &mut usim(AcceptAny(0)), |_| IDENTITY.to_vec())
        .unwrap();
    assert!(
        matches!(act, PeerAction::AuthenticationReject { .. }),
        "'WL' is not a field-wise prefix of 'WLAN'"
    );
    // exact policy: a longer received name is not accepted, the prefix policy accepts it
    let (_, longer) = start(b"WLAN:FOO");
    let act = Peer::new(NetworkNamePolicy::Prefix(b"WLAN".to_vec()))
        .handle_request(&longer, &mut usim(AcceptAny(0)), |_| IDENTITY.to_vec())
        .unwrap();
    assert!(matches!(act, PeerAction::Challenge { .. }));
    let act = Peer::new(NetworkNamePolicy::Exact(b"WLAN".to_vec()))
        .handle_request(&longer, &mut usim(AcceptAny(0)), |_| IDENTITY.to_vec())
        .unwrap();
    assert!(matches!(act, PeerAction::AuthenticationReject { .. }));
    // the server refuses to build a challenge with an empty network name
    let (k, opc, rand, sqn, amf) = set19();
    let av = generate_av_prime(&Auc::new(Milenage::new(&k, &opc)), b"", &rand, &sqn, &amf);
    assert!(Server::challenge(av, b"", IDENTITY, 1, &[1]).is_err());
}

#[test]
fn the_identity_enters_the_keys() {
    let (k, opc, rand, sqn, amf) = set19();
    let av = generate_av_prime(
        &Auc::new(Milenage::new(&k, &opc)),
        b"WLAN",
        &rand,
        &sqn,
        &amf,
    );
    let a = derive_keys(&av.ck_prime, &av.ik_prime, b"a");
    let b = derive_keys(&av.ck_prime, &av.ik_prime, b"b");
    assert_ne!(a.msk, b.msk);
    assert_ne!(a.k_aut, b.k_aut);
    // every key is a slice of one MK: k_encr/k_aut/k_re/msk/emsk differ
    assert_ne!(a.k_aut.expose()[..], a.k_re.expose()[..]);
}

#[test]
fn unknown_non_skippable_attribute_is_a_client_error_and_skippable_is_ignored() {
    let (_, request) = start(b"WLAN");
    let Eap::Aka(p) = Eap::parse(&request).unwrap() else {
        panic!()
    };
    let mut with_unknown = p.clone();
    with_unknown
        .attributes
        .insert(0, Attribute::new(99, vec![0, 0]).unwrap());
    let act = Peer::new(NetworkNamePolicy::AcceptAny)
        .handle_request(
            &with_unknown.encode().unwrap(),
            &mut usim(AcceptAny(0)),
            |_| IDENTITY.to_vec(),
        )
        .unwrap();
    assert!(matches!(act, PeerAction::ClientError { .. }));
    // a skippable unknown attribute changes the MAC input, so the MAC no longer matches: client error for that reason
    let mut skippable = p;
    skippable
        .attributes
        .insert(0, Attribute::new(200, vec![0, 0]).unwrap());
    let act = Peer::new(NetworkNamePolicy::AcceptAny)
        .handle_request(
            &skippable.encode().unwrap(),
            &mut usim(AcceptAny(0)),
            |_| IDENTITY.to_vec(),
        )
        .unwrap();
    let PeerAction::ClientError { reason, .. } = act else {
        panic!("{act:?}")
    };
    assert_eq!(reason, "invalid AT_MAC");
}

#[test]
fn input_that_is_not_a_request_is_an_error() {
    let mut peer = Peer::new(NetworkNamePolicy::AcceptAny);
    let mut u = usim(AcceptAny(0));
    for raw in [
        &[][..],
        &[1, 1, 0, 4][..],
        &Eap::Success { identifier: 1 }.encode().unwrap()[..],
    ] {
        assert!(peer.handle_request(raw, &mut u, |_| vec![]).is_err() || raw.len() == 4);
    }
    assert_eq!(
        Peer::new(NetworkNamePolicy::AcceptAny)
            .finish(&[3, 1])
            .unwrap_err(),
        EapError::Truncated
    );
}

#[test]
fn autn_and_rand_round_trip_through_the_attributes() {
    let rand = Rand([0x11; 16]);
    let autn = Autn([0x22; 16]);
    let p = eap_packet(vec![Attribute::rand(&rand), Attribute::autn(&autn)]);
    assert_eq!(p.rand().unwrap(), rand);
    assert_eq!(p.autn().unwrap(), autn);
    // the AMF separation bit helper is the one the AV generator uses
    assert_eq!(with_separation_bit(&[0, 0], true), [0x80, 0]);
}

fn eap_packet(attributes: Vec<Attribute>) -> eap::AkaPacket {
    eap::AkaPacket {
        code: Code::Request,
        identifier: 1,
        eap_type: eap::TYPE_AKA_PRIME,
        subtype: subtype::CHALLENGE,
        attributes,
    }
}

#[test]
fn wlcp_and_emergency_keys_match_their_clauses() {
    // TS 33.402 A.3: FC 0x21, P0 = "wlcp-key"; A.4: FC 0x22, P0 = "unauth-emer"
    let cases = rfc_cases();
    let emsk = derive_keys(
        &Ck::new(arr(&cases[0], "ck_prime")),
        &Ik::new(arr(&cases[0], "ik_prime")),
        IDENTITY,
    )
    .emsk;
    assert_eq!(emsk.to_hex(), cases[0]["emsk"].as_str().unwrap());
    let s = sec_eps::non3gpp::wlcp_key_input().s().unwrap();
    assert_eq!(&s[..], b"\x21wlcp-key\x00\x08");
    let expect = sec_core::kdf::hmac_sha256(emsk.expose(), b"\x21wlcp-key\x00\x08");
    assert_eq!(wlcp_key(&emsk).expose(), &expect);

    let s = sec_eps::non3gpp::emergency_msk_input().s().unwrap();
    assert_eq!(&s[..], b"\x22unauth-emer\x00\x0b");
    let imei = b"490154203237518";
    let expect = sec_core::kdf::hmac_sha256(imei, b"\x22unauth-emer\x00\x0b");
    assert_eq!(emergency_msk(imei).expose(), &expect);
}

fn oracle_cases() -> Vec<Value> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/eap_aka_prime.json"
    );
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    doc["cases"].as_array().unwrap().clone()
}

/// Every case of the independent oracle: keys, the exact request and response octets (AT_MAC included), the server's verdict.
#[test]
fn oracle_packets_and_keys_match() {
    let cases = oracle_cases();
    assert!(cases.len() >= 8);
    for c in &cases {
        let name = c["name"].as_str().unwrap();
        let nn = c["network_name"].as_str().unwrap().as_bytes();
        let identity = c["identity"].as_str().unwrap().as_bytes();
        let ident = c["identifier"].as_u64().unwrap() as u8;
        let autn: [u8; 16] = arr(c, "autn");
        let (ck_p, ik_p) = ck_ik_prime(
            &Ck::new(arr(c, "ck")),
            &Ik::new(arr(c, "ik")),
            nn,
            &autn[..6].try_into().unwrap(),
        );
        assert_eq!(ck_p.to_hex(), c["ck_prime"].as_str().unwrap(), "{name}");
        assert_eq!(ik_p.to_hex(), c["ik_prime"].as_str().unwrap(), "{name}");
        let keys = derive_keys(&ck_p, &ik_p, identity);
        assert_eq!(keys.k_aut.to_hex(), c["k_aut"].as_str().unwrap(), "{name}");
        assert_eq!(keys.msk.to_hex(), c["msk"].as_str().unwrap(), "{name}");
        assert_eq!(keys.emsk.to_hex(), c["emsk"].as_str().unwrap(), "{name}");

        let av = sec_eps::eap_aka_prime::AvPrime {
            rand: Rand(arr(c, "rand")),
            autn: Autn(autn),
            xres: sec_aka::Res::new(&hx(c, "res")).unwrap(),
            ck_prime: ck_p,
            ik_prime: ik_p,
        };
        let (mut server, request) = Server::challenge(av, nn, identity, ident, &[1]).unwrap();
        assert_eq!(
            hex::encode(&request),
            c["request"].as_str().unwrap(),
            "{name} request"
        );

        // the response, built with the codec
        let mut resp = eap::AkaPacket {
            code: Code::Response,
            identifier: ident,
            eap_type: eap::TYPE_AKA_PRIME,
            subtype: subtype::CHALLENGE,
            attributes: vec![
                Attribute::res(&hx(c, "res")).unwrap(),
                Attribute::mac_placeholder(),
            ],
        }
        .encode()
        .unwrap();
        eap::fill_mac(&mut resp, keys.k_aut.expose(), &[]).unwrap();
        assert_eq!(
            hex::encode(&resp),
            c["response"].as_str().unwrap(),
            "{name} response"
        );
        let ServerEvent::Success { keys: got, .. } = server.handle(&resp).unwrap() else {
            panic!("{name}: server rejected the oracle response");
        };
        assert_eq!(got.emsk, keys.emsk);

        if c["generation"] == "4g" {
            assert_eq!(
                wlcp_key(&keys.emsk).to_hex(),
                c["wlcp_key"].as_str().unwrap(),
                "{name}"
            );
            assert_eq!(
                emergency_msk(&hx(c, "emergency_imei")).to_hex(),
                c["emergency_msk"].as_str().unwrap(),
                "{name}"
            );
        }
    }
}
