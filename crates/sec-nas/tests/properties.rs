//! Properties of NAS protection: protect then unprotect gives the message back for every header type, algorithm, connection, direction and
//! COUNT; the receiver's COUNT estimate is the minimal higher one; nothing panics on arbitrary input; any change to a protected message is
//! caught when integrity is on.

use proptest::prelude::*;
use sec_ciphers::{CipherAlg, Direction, IntegrityAlg};
use sec_core::Key128;
use sec_nas::{
    Connection, Endpoint, Error, Generation, HeaderType, Keys, NasCount, Role,
    header::{self, Parsed},
    protect::{protect, unprotect, unprotect_with_count},
};

fn keys(int_alg: IntegrityAlg, enc_alg: CipherAlg, ki: [u8; 16], ke: [u8; 16]) -> Keys {
    Keys {
        int_key: Key128::new(ki),
        enc_key: Key128::new(ke),
        int_alg,
        enc_alg,
    }
}

fn generation() -> impl Strategy<Value = Generation> {
    prop_oneof![Just(Generation::Nr), Just(Generation::Eps)]
}

fn header_type() -> impl Strategy<Value = HeaderType> {
    (1u8..=4).prop_map(|v| HeaderType::from_value(v).unwrap())
}

fn algs() -> impl Strategy<Value = (IntegrityAlg, CipherAlg)> {
    prop_oneof![
        Just((IntegrityAlg::Aes, CipherAlg::Aes)),
        Just((IntegrityAlg::Aes, CipherAlg::Null)),
        Just((IntegrityAlg::Null, CipherAlg::Aes)),
        Just((IntegrityAlg::Null, CipherAlg::Null)),
    ]
}

fn conn() -> impl Strategy<Value = Connection> {
    prop_oneof![Just(Connection::ThreeGpp), Just(Connection::NonThreeGpp)]
}

fn dir() -> impl Strategy<Value = Direction> {
    prop_oneof![Just(Direction::Uplink), Just(Direction::Downlink)]
}

fn count() -> impl Strategy<Value = NasCount> {
    (0u32..(1 << 24)).prop_map(|v| NasCount::from_value(v).unwrap())
}

proptest! {
    #[test]
    fn protect_then_unprotect_returns_the_message(
        g in generation(), (ia, ea) in algs(), ki in any::<[u8; 16]>(), ke in any::<[u8; 16]>(), c in conn(), d in dir(),
        n in count(), ht in header_type(), plain in prop::collection::vec(any::<u8>(), 0..200),
    ) {
        let k = keys(ia, ea, ki, ke);
        let wire = protect(g, &k, c, d, n, ht, &plain).unwrap();
        // a receiver that accepted the previous COUNT estimates this one
        let last = n.value().checked_sub(1).map(|v| NasCount::from_value(v).unwrap());
        let u = unprotect(g, &k, c, d, last, &wire).unwrap();
        prop_assert_eq!(&u.plain, &plain);
        prop_assert_eq!(u.count, n);
        prop_assert_eq!(u.header_type, ht);
        // a ciphered message differs from the plain one (AES), an integrity-only one carries it as it is
        let view = match header::parse(g, &wire).unwrap() { Parsed::Protected(v) => v, other => panic!("{other:?}") };
        if !ht.ciphered() || ea == CipherAlg::Null {
            prop_assert_eq!(view.body, &u.plain[..]);
        }
        prop_assert_eq!(view.sqn, n.sqn);
    }

    #[test]
    fn any_change_is_caught_when_integrity_is_on(
        g in generation(), ki in any::<[u8; 16]>(), ke in any::<[u8; 16]>(), n in count(), ht in header_type(),
        plain in prop::collection::vec(any::<u8>(), 1..100), at in any::<prop::sample::Index>(), bit in 0u8..8,
    ) {
        let k = keys(IntegrityAlg::Aes, CipherAlg::Aes, ki, ke);
        let wire = protect(g, &k, Connection::ThreeGpp, Direction::Uplink, n, ht, &plain).unwrap();
        // the first octet(s) hold the discriminators and the header type: parsed, not covered by the MAC
        let skip = if g == Generation::Nr { 2 } else { 1 };
        let i = skip + at.index(wire.len() - skip);
        let mut bad = wire.clone();
        bad[i] ^= 1 << bit;
        let last = n.value().checked_sub(1).map(|v| NasCount::from_value(v).unwrap());
        prop_assert!(unprotect(g, &k, Connection::ThreeGpp, Direction::Uplink, last, &bad).is_err());
    }

    #[test]
    fn the_estimate_is_the_smallest_higher_count_with_that_sqn(last in count(), sqn in any::<u8>()) {
        match NasCount::estimate(Some(last), sqn) {
            Ok(c) => {
                prop_assert_eq!(c.sqn, sqn);
                prop_assert!(c > last);
                // minimal: one overflow less would not be higher
                if c.overflow > 0 {
                    let lower = NasCount { overflow: c.overflow - 1, sqn };
                    prop_assert!(lower <= last);
                }
            }
            Err(e) => {
                prop_assert_eq!(e, Error::CountWrap);
                prop_assert_eq!(last.overflow, 0xFFFF);
            }
        }
        let first = NasCount::estimate(None, sqn).unwrap();
        prop_assert_eq!((first.overflow, first.sqn), (0, sqn));
    }

    #[test]
    fn short_estimates_are_minimal_and_matching(last in count(), low in 0u8..32) {
        if let Ok(c) = NasCount::estimate_short(Some(last), low, 5) {
            prop_assert_eq!(c.value() & 31, u32::from(low));
            prop_assert!(c > last);
            prop_assert!(c.value() - last.value() <= 32);
        }
    }

    #[test]
    fn count_value_round_trips(v in 0u32..(1 << 24)) {
        let c = NasCount::from_value(v).unwrap();
        prop_assert_eq!(c.value(), v);
        prop_assert_eq!(c.next().map(NasCount::value).ok(), (v + 1 < (1 << 24)).then_some(v + 1));
    }

    #[test]
    fn parsing_arbitrary_bytes_never_panics(g in generation(), bytes in prop::collection::vec(any::<u8>(), 0..64)) {
        let _ = header::parse(g, &bytes);
        let k = keys(IntegrityAlg::Aes, CipherAlg::Aes, [1; 16], [2; 16]);
        let _ = unprotect(g, &k, Connection::ThreeGpp, Direction::Downlink, None, &bytes);
        let _ = unprotect_with_count(g, &k, Connection::NonThreeGpp, Direction::Uplink, NasCount::default(), &bytes);
        let _ = sec_nas::protect::verify_eps_service_request(&k, None, &bytes);
        let _ = sec_nas::names::describe_5gs(&bytes);
        let _ = sec_nas::acceptance::ue_may_process_unprotected(&bytes, false, false);
        let _ = sec_nas::acceptance::amf_may_process_unprotected(&bytes, false, true);
        let _ = sec_nas::acceptance::amf_ignores_mac_failure(&bytes, false, true);
        let _ = sec_nas::initial::layout(&bytes);
        let _ = sec_nas::initial::cleartext_part(&bytes);
        let _ = sec_nas::initial::open(&k, Connection::ThreeGpp, NasCount::default(), &bytes);
    }

    /// Any registration request built from table IEs: wrap then open gives the message back and the wire message has only cleartext IEs.
    #[test]
    fn container_round_trip(
        ke in any::<[u8; 16]>(), sqn in any::<u8>(), ov in 0u16..=0xFFFF,
        ident in prop::collection::vec(any::<u8>(), 0..20),
        nssai in prop::collection::vec(any::<u8>(), 0..30),
        sec_cap in prop::collection::vec(any::<u8>(), 2..10),
        with_mico in any::<bool>(),
    ) {
        use sec_nas::initial::{Opened, layout, wrap, open};
        let k = keys(IntegrityAlg::Aes, CipherAlg::Aes, [1; 16], ke);
        let mut m = vec![0x7E, 0x00, 0x41, 0x79];
        m.extend_from_slice(&(ident.len() as u16).to_be_bytes());
        m.extend_from_slice(&ident);
        m.extend_from_slice(&[0x2E, sec_cap.len() as u8]);
        m.extend_from_slice(&sec_cap);
        m.extend_from_slice(&[0x2F, nssai.len() as u8]);
        m.extend_from_slice(&nssai);
        if with_mico { m.push(0xB1); }
        let count = NasCount { overflow: ov, sqn };
        let wire = wrap(&k, Connection::ThreeGpp, count, &m).unwrap();
        let l = layout(&wire).unwrap();
        prop_assert!(l.ies.iter().all(|i| i.cleartext || i.iei == 0x71));
        prop_assert_eq!(open(&k, Connection::ThreeGpp, count, &wire).unwrap(), Opened::Message(m));
    }

    #[test]
    fn two_endpoints_stay_in_sync_for_any_message_sequence(
        g in generation(), ki in any::<[u8; 16]>(), ke in any::<[u8; 16]>(),
        msgs in prop::collection::vec((header_type(), prop::collection::vec(any::<u8>(), 0..40), any::<bool>()), 1..300),
    ) {
        let k = keys(IntegrityAlg::Aes, CipherAlg::Aes, ki, ke);
        let mut ue = Endpoint::new(g, Role::Ue, Connection::ThreeGpp, k.clone());
        let mut net = Endpoint::new(g, Role::Network, Connection::ThreeGpp, k);
        for (ht, plain, uplink) in msgs {
            let (tx, rx) = if uplink { (&mut ue, &mut net) } else { (&mut net, &mut ue) };
            let wire = tx.send(ht, &plain).unwrap();
            let got = rx.receive(&wire).unwrap();
            prop_assert_eq!(got.plain, plain);
        }
    }
}
