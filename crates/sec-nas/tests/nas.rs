//! NAS protection against the independent oracle (vectors/nas.json) and the receiver rules of TS 24.501 4.4.3.

use sec_ciphers::{CipherAlg, Direction, IntegrityAlg};
use sec_core::{Key128, hex};
use sec_nas::{
    Connection, Endpoint, Error, Generation, HeaderType, Keys, NasCount, Role,
    header::{self, Parsed},
    protect::{eps_service_request, protect, unprotect, verify_eps_service_request},
};
use serde_json::Value;

fn read(file: &str) -> Value {
    let path = format!("{}/../../vectors/{file}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn doc() -> Value {
    read("nas.json")
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("{k} in {v}"))
}
fn n(v: &Value, k: &str) -> u32 {
    v[k].as_u64().unwrap() as u32
}

fn keys(c: &Value) -> Keys {
    Keys {
        int_key: Key128::from_hex(s(c, "kint"), "KNASint").unwrap(),
        enc_key: Key128::from_hex(s(c, "kenc"), "KNASenc").unwrap(),
        int_alg: IntegrityAlg::from_number(n(c, "int_alg") as u8).unwrap(),
        enc_alg: CipherAlg::from_number(n(c, "enc_alg") as u8).unwrap(),
    }
}

fn generation(c: &Value) -> Generation {
    if s(c, "gen") == "5g" {
        Generation::Nr
    } else {
        Generation::Eps
    }
}
fn conn(c: &Value) -> Connection {
    if n(c, "conn") == 2 {
        Connection::NonThreeGpp
    } else {
        Connection::ThreeGpp
    }
}
fn dir(c: &Value) -> Direction {
    if n(c, "dir") == 0 {
        Direction::Uplink
    } else {
        Direction::Downlink
    }
}

#[test]
fn protect_and_unprotect_match_the_oracle() {
    let mut cases = doc()["cases"].as_array().unwrap().clone();
    // 5G: 2 connections, EPS: 1; 2 directions; 4 header types; 4 algorithm pairs of {0, 2} and 4 of {1, 3}
    assert_eq!(cases.len(), 192);
    // EPS only: header types 5 and 11
    cases.extend(read("nas_eps.json")["cases"].as_array().unwrap().clone());
    assert_eq!(cases.len(), 213);
    for c in cases {
        let k = keys(&c);
        let count = NasCount::from_value(n(&c, "count")).unwrap();
        let ht = HeaderType::from_value(n(&c, "htype") as u8).unwrap();
        let plain = hex::decode(s(&c, "plain")).unwrap();
        let got = protect(generation(&c), &k, conn(&c), dir(&c), count, ht, &plain).unwrap();
        assert_eq!(hex::encode(&got), s(&c, "protected"), "{c}");
        // the receiver whose largest accepted COUNT is the previous one estimates the same COUNT (also across an SQN wrap)
        let last = count
            .value()
            .checked_sub(1)
            .map(|v| NasCount::from_value(v).unwrap());
        let u = unprotect(generation(&c), &k, conn(&c), dir(&c), last, &got).unwrap();
        assert_eq!(u.plain, plain, "{c}");
        assert_eq!(u.count, count, "{c}");
        assert_eq!(u.header_type, ht);
    }
}

#[test]
fn any_flipped_bit_is_caught_when_integrity_is_on() {
    for c in doc()["cases"].as_array().unwrap() {
        if n(c, "int_alg") != 2 {
            continue;
        }
        let k = keys(c);
        let bytes = hex::decode(s(c, "protected")).unwrap();
        let count = NasCount::from_value(n(c, "count")).unwrap();
        let skip = if s(c, "gen") == "5g" { 2 } else { 1 }; // the header type octet(s) are parsed, not covered by the MAC
        for i in skip..bytes.len() {
            let mut bad = bytes.clone();
            bad[i] ^= 0x01;
            // an altered SN changes the estimated COUNT but the MAC still fails
            let last = count
                .value()
                .checked_sub(1)
                .and_then(|v| NasCount::from_value(v).ok());
            assert!(
                unprotect(generation(c), &k, conn(c), dir(c), last, &bad).is_err(),
                "octet {i} of {c}"
            );
        }
        // wrong direction, wrong connection (5G) and wrong key are caught too
        let other_dir = if n(c, "dir") == 0 {
            Direction::Downlink
        } else {
            Direction::Uplink
        };
        let last = count
            .value()
            .checked_sub(1)
            .and_then(|v| NasCount::from_value(v).ok());
        assert_eq!(
            unprotect(generation(c), &k, conn(c), other_dir, last, &bytes).err(),
            Some(Error::MacMismatch)
        );
        if s(c, "gen") == "5g" {
            let other = if n(c, "conn") == 1 {
                Connection::NonThreeGpp
            } else {
                Connection::ThreeGpp
            };
            assert_eq!(
                unprotect(generation(c), &k, other, dir(c), last, &bytes).err(),
                Some(Error::MacMismatch)
            );
        }
        let mut wrong = k.clone();
        wrong.int_key = Key128::new([0x77; 16]);
        assert_eq!(
            unprotect(generation(c), &wrong, conn(c), dir(c), last, &bytes).err(),
            Some(Error::MacMismatch)
        );
    }
}

#[test]
fn null_integrity_is_not_checked_and_null_ciphering_is_the_identity() {
    for c in doc()["cases"].as_array().unwrap() {
        if n(c, "int_alg") != 0 {
            continue;
        }
        let k = keys(c);
        let mut bytes = hex::decode(s(c, "protected")).unwrap();
        let off = if s(c, "gen") == "5g" { 2 } else { 1 };
        assert_eq!(&bytes[off..off + 4], &[0; 4], "NIA0 / EIA0 MAC is all zero");
        bytes[off] ^= 0xFF; // any MAC is accepted
        let u = unprotect(generation(c), &k, conn(c), dir(c), None, &bytes).unwrap();
        if n(c, "enc_alg") == 0 {
            assert_eq!(hex::encode(&u.plain), s(c, "plain"));
            let body = &bytes[off + 5..];
            assert_eq!(u.plain, body, "NEA0 / EEA0 leaves the message as it is");
        }
    }
}

#[test]
fn replay_and_ordering_through_endpoints() {
    let k = Keys {
        int_key: Key128::new([1; 16]),
        enc_key: Key128::new([2; 16]),
        int_alg: IntegrityAlg::Aes,
        enc_alg: CipherAlg::Aes,
    };
    let mut ue = Endpoint::new(Generation::Nr, Role::Ue, Connection::ThreeGpp, k.clone());
    let mut amf = Endpoint::new(Generation::Nr, Role::Network, Connection::ThreeGpp, k);
    let plain = [0x7E, 0x00, 0x5E, 1, 2, 3];
    let m0 = ue
        .send(HeaderType::IntegrityProtectedAndCiphered, &plain)
        .unwrap();
    let m1 = ue.send(HeaderType::IntegrityProtected, &plain).unwrap();
    assert_eq!(ue.next_tx_count().value(), 2);
    assert_ne!(
        m0[7..],
        m1[7..],
        "same plain, different COUNT and header type"
    );
    let r0 = amf.receive(&m0).unwrap();
    assert_eq!((r0.plain.as_slice(), r0.count.value()), (&plain[..], 0));
    // a second delivery of m0 is a replay: the estimate moves to the next overflow and the MAC fails
    assert_eq!(amf.receive(&m0).err(), Some(Error::MacMismatch));
    assert_eq!(
        amf.last_rx_count().unwrap().value(),
        0,
        "a failure leaves the state unchanged"
    );
    assert_eq!(amf.receive(&m1).unwrap().count.value(), 1);
    // downlink goes the other way
    let d = amf
        .send(HeaderType::IntegrityProtectedAndCiphered, &plain)
        .unwrap();
    assert_eq!(ue.receive(&d).unwrap().plain, plain);
    // a message for the other direction is not accepted
    assert!(ue.receive(&m0).is_err());
    // a plain message is reported as such
    assert_eq!(
        amf.receive(&[0x7E, 0x00, 0x41]).err(),
        Some(Error::NotProtected)
    );
}

#[test]
fn sqn_wrap_increments_the_overflow_and_stays_in_sync() {
    let k = Keys {
        int_key: Key128::new([3; 16]),
        enc_key: Key128::new([4; 16]),
        int_alg: IntegrityAlg::Aes,
        enc_alg: CipherAlg::Aes,
    };
    let mut ue = Endpoint::new(Generation::Eps, Role::Ue, Connection::ThreeGpp, k.clone());
    let mut mme = Endpoint::new(Generation::Eps, Role::Network, Connection::ThreeGpp, k);
    for i in 0..600u32 {
        let m = ue
            .send(
                HeaderType::IntegrityProtectedAndCiphered,
                &[0x07, 0x5E, i as u8],
            )
            .unwrap();
        let r = mme.receive(&m).unwrap();
        assert_eq!(r.count.value(), i);
        assert_eq!(r.plain, [0x07, 0x5E, i as u8]);
    }
    assert_eq!(mme.last_rx_count().unwrap().overflow, 2);
}

#[test]
fn count_wrap_around_needs_a_new_key_unless_integrity_is_null() {
    let mut keys = Keys {
        int_key: Key128::new([5; 16]),
        enc_key: Key128::new([6; 16]),
        int_alg: IntegrityAlg::Aes,
        enc_alg: CipherAlg::Aes,
    };
    assert_eq!(NasCount::MAX.next(), Err(Error::CountWrap));
    let at_end = |keys: &Keys| {
        Endpoint::resume(
            Generation::Nr,
            Role::Ue,
            Connection::ThreeGpp,
            keys.clone(),
            NasCount::MAX,
            None,
        )
    };
    // at the end of the COUNT range sending stops with a real integrity algorithm (TS 24.501 4.4.3.5)
    let mut e = at_end(&keys);
    assert_eq!(
        e.send(HeaderType::IntegrityProtected, &[0x7E, 0, 0x41])
            .err(),
        Some(Error::CountWrap)
    );
    assert_eq!(
        e.next_tx_count(),
        NasCount::MAX,
        "the failed send consumed nothing"
    );
    // 5G-IA0 lets the COUNT wrap and the context stays in use
    keys.int_alg = IntegrityAlg::Null;
    keys.enc_alg = CipherAlg::Null;
    let mut e = at_end(&keys);
    assert!(
        e.send(HeaderType::IntegrityProtected, &[0x7E, 0, 0x41])
            .is_ok()
    );
    assert_eq!(e.next_tx_count(), NasCount::default());
    // a new context restarts both COUNTs
    e.new_context(keys);
    assert_eq!(e.next_tx_count().value(), 0);
    assert!(e.last_rx_count().is_none());
}

#[test]
fn every_algorithm_number_protects_and_unprotects_in_both_generations() {
    // SNOW 3G and ZUC (algorithms 1 and 3) work like AES: ciphering and MAC round trip, a flipped bit fails the MAC
    for generation in [Generation::Nr, Generation::Eps] {
        for (int_alg, enc_alg) in IntegrityAlg::ALL.into_iter().zip(CipherAlg::ALL) {
            let keys = Keys {
                int_key: Key128::new([1; 16]),
                enc_key: Key128::new([2; 16]),
                int_alg,
                enc_alg,
            };
            let plain = match generation {
                Generation::Nr => [0x7E, 0, 0x41, 9, 8, 7],
                _ => [0x07, 0x41, 0x71, 9, 8, 7],
            };
            let count = NasCount::from_value(0x0102).unwrap();
            let wire = protect(
                generation,
                &keys,
                Connection::ThreeGpp,
                Direction::Uplink,
                count,
                HeaderType::IntegrityProtectedAndCiphered,
                &plain,
            )
            .unwrap();
            let back = sec_nas::protect::unprotect_with_count(
                generation,
                &keys,
                Connection::ThreeGpp,
                Direction::Uplink,
                count,
                &wire,
            )
            .unwrap();
            assert_eq!(
                back.plain,
                plain,
                "{generation:?} EIA{} EEA{}",
                int_alg.number(),
                enc_alg.number()
            );
            if int_alg != IntegrityAlg::Null {
                let mut bad = wire.clone();
                *bad.last_mut().unwrap() ^= 1;
                assert!(
                    matches!(
                        sec_nas::protect::unprotect_with_count(
                            generation,
                            &keys,
                            Connection::ThreeGpp,
                            Direction::Uplink,
                            count,
                            &bad
                        ),
                        Err(Error::MacMismatch)
                    ),
                    "{generation:?} EIA{}",
                    int_alg.number()
                );
            }
        }
    }
}

#[test]
fn eps_service_request_short_form() {
    for c in doc()["service_request"].as_array().unwrap() {
        let k = Keys {
            int_key: Key128::from_hex(s(c, "kint"), "k").unwrap(),
            enc_key: Key128::new([0; 16]),
            int_alg: IntegrityAlg::Aes,
            enc_alg: CipherAlg::Null,
        };
        let count = NasCount::from_value(n(c, "count")).unwrap();
        let m = eps_service_request(&k, n(c, "ksi") as u8, count).unwrap();
        assert_eq!(hex::encode(&m), s(c, "message"));
        // the receiver knows the largest accepted COUNT; the 5 LSB of the SN complete it
        let last = count
            .value()
            .checked_sub(1)
            .map(|v| NasCount::from_value(v).unwrap());
        assert_eq!(verify_eps_service_request(&k, last, &m).unwrap(), count);
        let mut bad = m;
        bad[3] ^= 1;
        assert_eq!(
            verify_eps_service_request(&k, last, &bad),
            Err(Error::MacMismatch)
        );
        let Parsed::EpsServiceRequest(p) = header::parse(Generation::Eps, &m).unwrap() else {
            panic!()
        };
        assert_eq!(u32::from(p.ksi), n(c, "ksi"));
    }
}

#[test]
fn initial_message_with_container_through_the_endpoints() {
    use sec_nas::initial::{Kind, layout};
    let keys = |_| Keys {
        int_key: Key128::new([0x21; 16]),
        enc_key: Key128::new([0x42; 16]),
        int_alg: IntegrityAlg::Aes,
        enc_alg: CipherAlg::Aes,
    };
    let mut ue = Endpoint::new(Generation::Nr, Role::Ue, Connection::ThreeGpp, keys(0));
    let mut amf = Endpoint::new(Generation::Nr, Role::Network, Connection::ThreeGpp, keys(0));
    // REGISTRATION REQUEST with a requested NSSAI (non-cleartext) and a UE security capability (cleartext)
    let mut full = vec![0x7E, 0x00, 0x41, 0x79, 0x00, 0x04, 0xF2, 0x01, 0x02, 0x03];
    full.extend_from_slice(&[0x2E, 0x02, 0xF0, 0xF0, 0x2F, 0x03, 0x02, 0x01, 0x01]);
    let wire = ue.send_initial(&full).unwrap();
    // on the wire: header type 1, the NSSAI is not visible
    assert_eq!(wire[1] & 0x0F, 1);
    assert!(!wire.windows(3).any(|w| w == [0x2F, 0x03, 0x02]));
    let got = amf.receive_initial(&wire).unwrap();
    assert_eq!(got.plain, full);
    assert_eq!(got.count.value(), 0);
    // a plain `receive` shows the outer message with the container
    let mut amf2 = Endpoint::new(Generation::Nr, Role::Network, Connection::ThreeGpp, keys(0));
    let outer = amf2.receive(&wire).unwrap().plain;
    let l = layout(&outer).unwrap();
    assert_eq!(l.kind, Kind::RegistrationRequest);
    assert!(l.container().is_some());
    // the COUNT advanced on both sides; a second message is accepted, a replay of the first is not
    let wire2 = ue.send_initial(&full).unwrap();
    assert_eq!(amf.receive_initial(&wire2).unwrap().count.value(), 1);
    assert!(amf.receive_initial(&wire).is_err());
    // wrong roles and generations are refused
    assert!(amf.send_initial(&full).is_err());
    let mut eps = Endpoint::new(Generation::Eps, Role::Ue, Connection::ThreeGpp, keys(0));
    assert!(eps.send_initial(&full).is_err());
}

#[test]
fn partial_ciphering_is_only_for_the_control_plane_service_request() {
    let k = Keys {
        int_key: Key128::new([1; 16]),
        enc_key: Key128::new([2; 16]),
        int_alg: IntegrityAlg::Aes,
        enc_alg: CipherAlg::Aes,
    };
    let send = |generation, plain: &[u8]| {
        protect(
            generation,
            &k,
            Connection::ThreeGpp,
            Direction::Uplink,
            NasCount::default(),
            HeaderType::IntegrityProtectedAndPartiallyCiphered,
            plain,
        )
    };
    // NAS message container of 2 octets: only those change
    let plain = [0x07, 0x4D, 0x00, 0x67, 0x02, 0xAA, 0xBB, 0xD1];
    let out = send(Generation::Eps, &plain).unwrap();
    let body = &out[6..];
    assert_eq!((&body[..5], body[7]), (&plain[..5], 0xD1));
    assert_ne!(&body[5..7], &plain[5..7]);
    // unknown IEIs before the container (TS 24.007 11.2.4, EPS): 0x70 has a one-octet length, 0x79 a two-octet length
    for unknown in [&[0x70, 0x01, 0xEE][..], &[0x79, 0x00, 0x01, 0xEE]] {
        let head = [&[0x07, 0x4D, 0x00][..], unknown, &[0x67, 0x02]].concat();
        let plain = [&head[..], &[0xAA, 0xBB]].concat();
        let out = send(Generation::Eps, &plain).unwrap();
        let (clear, ciphered) = out[6..].split_at(head.len());
        assert_eq!(clear, head);
        assert_ne!(ciphered, [0xAA, 0xBB]);
    }
    for bad in [
        &[0x07, 0x41, 0x00][..],                                 // another message
        &[0x07, 0x4D],                                           // too short
        &[0x07, 0x4D, 0x00, 0x67, 0x05, 0xAA],                   // container past the end
        &[0x07, 0x4D, 0x00, 0x78, 0x00],                         // half a length
        &[0x07, 0x4D, 0x00, 0x67, 0x01, 1, 0x78, 0x00, 0x01, 2], // both containers
    ] {
        assert!(
            matches!(send(Generation::Eps, bad), Err(Error::Malformed(_))),
            "{bad:02x?}"
        );
    }
    assert!(matches!(
        send(Generation::Nr, &plain),
        Err(Error::InvalidParameter(_))
    ));
}
