//! Properties of the EAP codec and the EAP-AKA' primitives over random input.

use proptest::prelude::*;
use sec_eps::{
    eap::{self, AkaPacket, Attribute, Code, Eap, subtype},
    eap_aka_prime::{network_name_matches, prf_prime},
};

fn attribute() -> impl Strategy<Value = Attribute> {
    // types 0..=255, values whose encoding is a whole number of 4-octet units
    (any::<u8>(), 0usize..60).prop_flat_map(|(ty, units)| {
        prop::collection::vec(any::<u8>(), units * 4 + 2)
            .prop_map(move |v| Attribute::new(ty, v).unwrap())
    })
}

fn aka_packet() -> impl Strategy<Value = AkaPacket> {
    (
        any::<bool>(),
        any::<u8>(),
        prop_oneof![Just(eap::TYPE_AKA), Just(eap::TYPE_AKA_PRIME)],
        any::<u8>(),
        prop::collection::vec(attribute(), 0..8),
    )
        .prop_map(
            |(req, identifier, eap_type, subtype, attributes)| AkaPacket {
                code: if req { Code::Request } else { Code::Response },
                identifier,
                eap_type,
                subtype,
                attributes,
            },
        )
}

proptest! {
    #[test]
    fn an_encoded_packet_parses_back(p in aka_packet()) {
        let bytes = p.encode().unwrap();
        prop_assert_eq!(bytes.len() % 4, 0, "EAP-AKA packets are whole 4-octet units");
        prop_assert_eq!(Eap::parse(&bytes).unwrap(), Eap::Aka(p));
    }

    #[test]
    fn parsing_arbitrary_bytes_never_panics_and_is_stable(bytes in prop::collection::vec(any::<u8>(), 0..300)) {
        if let Ok(x) = Eap::parse(&bytes) {
            // whatever was accepted encodes to something that parses to the same value
            if let Ok(again) = x.encode() {
                prop_assert_eq!(Eap::parse(&again).unwrap(), x);
            }
        }
    }

    #[test]
    fn parsing_a_mutated_valid_packet_never_panics(p in aka_packet(), at_ in any::<prop::sample::Index>(), v in any::<u8>(), cut in any::<prop::sample::Index>()) {
        let mut bytes = p.encode().unwrap();
        let i = at_.index(bytes.len());
        bytes[i] = v;
        let _ = Eap::parse(&bytes);
        bytes.truncate(cut.index(bytes.len() + 1));
        let _ = Eap::parse(&bytes);
    }

    #[test]
    fn the_attribute_walk_rejects_what_it_cannot_frame(tail in prop::collection::vec(any::<u8>(), 0..12)) {
        // a packet whose attribute area is arbitrary octets: either a clean error or attributes that tile the area
        let mut b = vec![1, 7, 0, 0, eap::TYPE_AKA_PRIME, subtype::CHALLENGE, 0, 0];
        b.extend_from_slice(&tail);
        let len = (b.len() as u16).to_be_bytes();
        b[2..4].copy_from_slice(&len);
        if let Ok(Eap::Aka(p)) = Eap::parse(&b) {
            prop_assert_eq!(p.attributes.iter().map(|a| a.encoded_len()).sum::<usize>(), tail.len());
        }
    }

    #[test]
    fn at_mac_verifies_and_every_other_octet_is_covered(
        k_aut in any::<[u8; 32]>(), identifier in any::<u8>(), rand in any::<[u8; 16]>(), extra in prop::collection::vec(any::<u8>(), 0..16),
        flip in any::<prop::sample::Index>(), bit in 0u8..8, padding in prop::collection::vec(any::<u8>(), 0..8),
    ) {
        let mut raw = AkaPacket {
            code: Code::Request,
            identifier,
            eap_type: eap::TYPE_AKA_PRIME,
            subtype: subtype::CHALLENGE,
            attributes: vec![Attribute::rand(&sec_core::Rand(rand)), Attribute::mac_placeholder()],
        }
        .encode()
        .unwrap();
        eap::fill_mac(&mut raw, &k_aut, &extra).unwrap();
        prop_assert!(eap::verify_mac(&raw, &k_aut, &extra).unwrap());
        // lower-layer padding after the EAP Length is ignored
        let mut padded = raw.clone();
        padded.extend_from_slice(&padding);
        prop_assert!(eap::verify_mac(&padded, &k_aut, &extra).unwrap());
        // the extra data, the key and any bit of the packet matter
        let mut other = extra.clone();
        other.push(0);
        prop_assert!(!eap::verify_mac(&raw, &k_aut, &other).unwrap());
        let mut wrong = k_aut;
        wrong[0] ^= 1;
        prop_assert!(!eap::verify_mac(&raw, &wrong, &extra).unwrap());
        let i = flip.index(raw.len());
        let mut bad = raw.clone();
        bad[i] ^= 1 << bit;
        // a flipped bit in the Length may make the packet unparsable (an error) or the MAC wrong; never a successful verification
        prop_assert!(!matches!(eap::verify_mac(&bad, &k_aut, &extra), Ok(true)));
    }

    #[test]
    fn prf_prime_has_the_requested_length_and_prefix_property(k in any::<[u8; 32]>(), s in prop::collection::vec(any::<u8>(), 0..64), a in 0usize..200, b in 0usize..200) {
        let x = prf_prime(&k, &s, a);
        let y = prf_prime(&k, &s, a + b);
        prop_assert_eq!(x.len(), a);
        prop_assert_eq!(y.len(), a + b);
        prop_assert_eq!(&x[..], &y[..a]);
    }

    #[test]
    fn network_name_matching_is_reflexive_and_prefix_by_colon_fields(name in "[A-Za-z0-9:.]{1,30}", extra in "[A-Za-z0-9.]{1,10}") {
        prop_assert!(network_name_matches(name.as_bytes(), name.as_bytes()));
        // a received name that extends the local name by whole colon-separated fields matches; one that merely continues the last field does not
        let longer = format!("{name}:{extra}");
        prop_assert!(network_name_matches(name.as_bytes(), longer.as_bytes()));
        let glued = format!("{name}{extra}");
        prop_assert!(!network_name_matches(name.as_bytes(), glued.as_bytes()) || name.ends_with(':'));
    }
}
