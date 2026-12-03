//! Properties of the SUCI over random subscribers, keys and malformed input.

use proptest::prelude::*;
use sec_core::{Plmn, rng::DeterministicRng};
use sec_suci::{
    HomeNetworkKey, RoutingIndicator, Scheme, Subscriber, Suci, conceal, conceal_with_ephemeral,
    deconceal, ecies, x963,
};

fn plmn() -> impl Strategy<Value = Plmn> {
    (0u16..1000, any::<bool>(), 0u16..1000).prop_map(|(mcc, three, mnc)| {
        let mnc = if three {
            format!("{mnc:03}")
        } else {
            format!("{:02}", mnc % 100)
        };
        Plmn::new(&format!("{mcc:03}"), &mnc).unwrap()
    })
}

fn subscriber() -> impl Strategy<Value = Subscriber> {
    prop_oneof![
        (plmn(), 1usize..=10).prop_flat_map(|(p, n)| {
            let max = 12 - p.mnc().len();
            prop::collection::vec(0u8..10, 1..=n.min(max)).prop_map(move |d| {
                let msin: String = d.iter().map(|x| char::from(b'0' + x)).collect();
                Subscriber::imsi(p, &msin).unwrap()
            })
        }),
        ("[a-z0-9._-]{1,40}", "[a-z0-9-]{1,10}\\.(com|org|net)")
            .prop_map(|(u, r)| Subscriber::nai(&u, &r).unwrap()),
    ]
}

fn scheme() -> impl Strategy<Value = Scheme> {
    prop_oneof![
        Just(Scheme::Null),
        Just(Scheme::ProfileA),
        Just(Scheme::ProfileB)
    ]
}

fn ri() -> impl Strategy<Value = RoutingIndicator> {
    "[0-9]{1,4}".prop_map(|s| RoutingIndicator::new(&s).unwrap())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn conceal_then_deconceal_returns_the_subscriber_in_every_encoding(sub in subscriber(), sch in scheme(), r in ri(), id in 0u8..255, seed in any::<[u8; 8]>()) {
        let (key, private) = match sch.profile() {
            Some(p) => {
                let private = ecies::generate_private_key(p, &mut DeterministicRng::new(b"home key"));
                (Some(HomeNetworkKey { id, public: ecies::public_key(p, &private).unwrap() }), Some(private))
            }
            None => (None, None),
        };
        let mut rng = DeterministicRng::new(&seed);
        let suci = conceal(&sub, sch, &r, key.as_ref(), &mut rng).unwrap();
        prop_assert_eq!(&deconceal(&suci, private.as_ref()).unwrap(), &sub);
        // the binary form, with and without the LV-E length, the NAI form and (IMSI) the suci-0 text all parse back to the same SUCI
        prop_assert_eq!(&Suci::from_mobile_identity(&suci.to_mobile_identity()).unwrap(), &suci);
        prop_assert_eq!(&Suci::from_lv_e(&suci.to_lv_e().unwrap()).unwrap(), &suci);
        if let Subscriber::Imsi { plmn, .. } = &sub {
            prop_assert_eq!(&suci.to_string().parse::<Suci>().unwrap(), &suci);
            let nai = Suci::from_nai_with_mnc_len(&suci.to_nai().unwrap(), Some(plmn.mnc().len())).unwrap();
            prop_assert_eq!(&nai, &suci);
        } else {
            prop_assert_eq!(&suci.to_nai().unwrap().parse::<Suci>().unwrap(), &suci);
        }
        // the scheme output has the size Annex C gives: input plus 40 octets (A) or 41 (B), or exactly the input (null)
        let input = sub.scheme_input().len();
        let overhead = sch.profile().map_or(0, |p| p.overhead());
        prop_assert_eq!(suci.scheme_output.len(), input + overhead);
    }

    #[test]
    fn two_concealments_of_one_subscriber_differ_but_null_does_not(sub in subscriber(), seed in any::<[u8; 8]>()) {
        let private = ecies::generate_private_key(ecies::Profile::A, &mut DeterministicRng::new(b"k"));
        let key = HomeNetworkKey { id: 1, public: ecies::public_key(ecies::Profile::A, &private).unwrap() };
        let mut rng = DeterministicRng::new(&seed);
        let a = conceal(&sub, Scheme::ProfileA, &RoutingIndicator::default(), Some(&key), &mut rng).unwrap();
        let b = conceal(&sub, Scheme::ProfileA, &RoutingIndicator::default(), Some(&key), &mut rng).unwrap();
        prop_assert_ne!(a.scheme_output, b.scheme_output);
        let n1 = conceal(&sub, Scheme::Null, &RoutingIndicator::default(), None, &mut rng).unwrap();
        let n2 = conceal(&sub, Scheme::Null, &RoutingIndicator::default(), None, &mut rng).unwrap();
        prop_assert_eq!(n1, n2);
    }

    #[test]
    fn any_change_to_the_scheme_output_is_rejected(sub in subscriber(), sch in prop_oneof![Just(Scheme::ProfileA), Just(Scheme::ProfileB)], at in any::<prop::sample::Index>(), bit in 0u8..8) {
        let p = sch.profile().unwrap();
        let private = ecies::generate_private_key(p, &mut DeterministicRng::new(b"k2"));
        let key = HomeNetworkKey { id: 3, public: ecies::public_key(p, &private).unwrap() };
        let eph = ecies::generate_private_key(p, &mut DeterministicRng::new(b"eph"));
        let mut suci = conceal_with_ephemeral(&sub, sch, &RoutingIndicator::default(), Some(&key), Some(&eph)).unwrap().suci;
        let i = at.index(suci.scheme_output.len());
        suci.scheme_output[i] ^= 1 << bit;
        prop_assert!(deconceal(&suci, Some(&private)).is_err());
    }

    #[test]
    fn parsers_never_panic_on_arbitrary_input(bytes in prop::collection::vec(any::<u8>(), 0..80), text in "\\PC{0,120}") {
        let _ = Suci::from_mobile_identity(&bytes);
        let _ = Suci::from_lv_e(&bytes);
        let _ = text.parse::<Suci>();
        let _ = Suci::from_nai_with_mnc_len(&text, Some(2));
        let _ = Suci::from_nai_with_mnc_len(&text, Some(7));
    }

    #[test]
    fn mutated_valid_suci_strings_never_panic_and_parsed_ones_re_encode(sub in subscriber(), at in any::<prop::sample::Index>(), ch in any::<char>()) {
        let suci = conceal(&sub, Scheme::Null, &RoutingIndicator::default(), None, &mut DeterministicRng::new(b"x")).unwrap();
        for s in [suci.to_string(), suci.to_nai().unwrap_or_default()] {
            let mut chars: Vec<char> = s.chars().collect();
            if chars.is_empty() { continue; }
            let i = at.index(chars.len());
            chars[i] = ch;
            let mutated: String = chars.into_iter().collect();
            if let Ok(x) = mutated.parse::<Suci>() {
                // whatever parsed encodes to the binary form and that parses to the same value
                prop_assert_eq!(Suci::from_mobile_identity(&x.to_mobile_identity()).unwrap(), x);
            }
        }
    }

    #[test]
    fn deconcealing_random_scheme_output_fails_cleanly(out in prop::collection::vec(any::<u8>(), 0..120), sch in prop_oneof![Just(Scheme::ProfileA), Just(Scheme::ProfileB)]) {
        let p = sch.profile().unwrap();
        let private = ecies::generate_private_key(p, &mut DeterministicRng::new(b"k3"));
        let suci = Suci::new(
            sec_suci::SupiType::Imsi,
            sec_suci::HomeNetwork::Plmn(Plmn::new("001", "01").unwrap()),
            RoutingIndicator::default(),
            sch,
            1,
            out,
        ).unwrap();
        prop_assert!(deconceal(&suci, Some(&private)).is_err());
        prop_assert!(ecies::decrypt(p, &private, &suci.scheme_output).is_err());
    }

    #[test]
    fn x963_output_has_the_requested_length_and_prefix_property(z in prop::collection::vec(any::<u8>(), 0..64), info in prop::collection::vec(any::<u8>(), 0..64), a in 0usize..200, b in 0usize..200) {
        let x = x963::kdf(&z, &info, a).unwrap();
        let y = x963::kdf(&z, &info, a + b).unwrap();
        prop_assert_eq!(x.len(), a);
        prop_assert_eq!(&x[..], &y[..a]);
    }
}

#[test]
fn a_scheme_output_that_does_not_fit_a_mobile_identity_is_refused() {
    use sec_suci::{HomeNetwork, RoutingIndicator, Scheme, SupiType};
    let plmn = HomeNetwork::Plmn(sec_core::Plmn::new("001", "01").unwrap());
    let make = |n: usize| {
        Suci::new(
            SupiType::Imsi,
            plmn.clone(),
            RoutingIndicator::default(),
            Scheme::Null,
            0,
            vec![0x11; n],
        )
    };
    // contents are 1 + 3 + 2 + 1 + 1 octets of header and the scheme output
    let max = usize::from(u16::MAX) - 8;
    let ok = make(max).unwrap();
    assert_eq!(ok.to_lv_e().unwrap().len(), 2 + usize::from(u16::MAX));
    assert!(make(max + 1).is_err());
    // a value built from the public fields is refused when encoding, not wrapped
    let bad = Suci {
        scheme_output: vec![0; max + 1],
        ..ok
    };
    assert!(bad.to_lv_e().is_err());
}
