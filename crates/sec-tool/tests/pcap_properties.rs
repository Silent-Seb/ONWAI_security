//! Properties of the capture reader and the packet layers, and a robustness run of the whole `pcap nas` pipeline over corrupted captures.
#![cfg(feature = "pcap-ngap")]

use proptest::prelude::*;
use sec_tool::pcap::{
    Capture, KeyConfig, analyse,
    net::{self, Chunk},
};

fn real() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/5g_attach.pcap"
    ))
    .unwrap()
}

fn classic(big: bool, packets: &[Vec<u8>]) -> Vec<u8> {
    let w = |v: &mut Vec<u8>, x: u32| {
        v.extend_from_slice(&if big {
            x.to_be_bytes()
        } else {
            x.to_le_bytes()
        })
    };
    let mut v = Vec::new();
    w(&mut v, 0xA1B2_C3D4);
    v.extend_from_slice(&if big { [0u8, 2, 0, 4] } else { [2, 0, 4, 0] });
    w(&mut v, 0);
    w(&mut v, 0);
    w(&mut v, 65535);
    w(&mut v, 1);
    for (i, p) in packets.iter().enumerate() {
        w(&mut v, i as u32);
        w(&mut v, 0);
        w(&mut v, p.len() as u32);
        w(&mut v, p.len() as u32);
        v.extend_from_slice(p);
    }
    v
}

fn chunk() -> impl Strategy<Value = Chunk> {
    (
        any::<u8>(),
        any::<u8>(),
        prop::collection::vec(any::<u8>(), 0..40),
    )
        .prop_map(|(ty, flags, value)| Chunk { ty, flags, value })
}

proptest! {
    #[test]
    fn a_classic_capture_is_written_back_identically(big in any::<bool>(), packets in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..120), 0..12)) {
        let file = classic(big, &packets);
        let c = Capture::parse(&file).unwrap();
        prop_assert_eq!(c.packets().count(), packets.len());
        for (p, o) in c.packets().zip(&packets) {
            prop_assert_eq!(&p.data, o);
        }
        prop_assert_eq!(c.to_bytes(), file);
    }

    #[test]
    fn replacing_packets_keeps_the_others(packets in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..60), 1..8), which in any::<prop::sample::Index>(), new in prop::collection::vec(any::<u8>(), 0..90)) {
        let mut c = Capture::parse(&classic(false, &packets)).unwrap();
        let i = which.index(packets.len());
        c.packets_mut().nth(i).unwrap().replace(new.clone());
        let again = Capture::parse(&c.to_bytes()).unwrap();
        for (j, p) in again.packets().enumerate() {
            prop_assert_eq!(&p.data, if j == i { &new } else { &packets[j] });
        }
    }

    #[test]
    fn the_capture_parser_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..200)) {
        let _ = Capture::parse(&bytes);
        // with a valid magic number in front, so the record walk runs on garbage
        for magic in [[0xD4u8, 0xC3, 0xB2, 0xA1], [0xA1, 0xB2, 0xC3, 0xD4], [0x0A, 0x0D, 0x0D, 0x0A]] {
            let mut f = magic.to_vec();
            f.extend_from_slice(&bytes);
            let _ = Capture::parse(&f).map(|c| c.to_bytes());
        }
    }

    #[test]
    fn corrupting_the_real_capture_never_panics_anywhere_in_the_pipeline(edits in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..40), cut in any::<prop::sample::Index>(), truncate in any::<bool>()) {
        let mut file = real();
        for (i, v) in &edits {
            let k = i.index(file.len());
            file[k] = *v;
        }
        if truncate {
            file.truncate(cut.index(file.len() + 1));
        }
        if let Ok(mut c) = Capture::parse(&file) {
            let keys = KeyConfig::parse("[[context]]\nkamf = \"9ac6b96147fc393dd4651145ba8e90bab7dc85aa609f46521178de741e37114c\"\n").unwrap();
            let (_, _) = analyse(&mut c, &keys, true);
            // the result is still a readable capture
            prop_assert!(Capture::parse(&c.to_bytes()).is_ok());
        }
    }

    #[test]
    fn sctp_chunks_build_and_parse_back(chunks in prop::collection::vec(chunk(), 0..6), head in any::<[u8; 12]>()) {
        let bytes = net::build_chunks(&head, &chunks);
        prop_assert_eq!(bytes.len() % 4, 0);
        let (h, parsed) = net::parse_chunks(&bytes).unwrap();
        prop_assert_eq!(h, head);
        prop_assert_eq!(parsed, chunks);
    }

    #[test]
    fn the_checksum_is_set_verified_and_sensitive(mut sctp in prop::collection::vec(any::<u8>(), 12..80), at in any::<prop::sample::Index>(), bit in 0u8..8) {
        net::set_checksum(&mut sctp);
        prop_assert!(net::checksum_ok(&sctp));
        let i = at.index(sctp.len());
        sctp[i] ^= 1 << bit;
        prop_assert!(!net::checksum_ok(&sctp));
    }

    #[test]
    fn layer_parsers_never_panic(link in prop_oneof![Just(0u32), Just(1), Just(12), Just(101), Just(108), Just(113), Just(276), any::<u32>()], bytes in prop::collection::vec(any::<u8>(), 0..120)) {
        if let Some(loc) = net::locate_sctp(link, &bytes) {
            let _ = net::parse_chunks(&loc.sctp);
            let rebuilt = net::rebuild(&bytes, &loc, &loc.sctp);
            prop_assert!(net::locate_sctp(link, &rebuilt).is_some());
        }
        let _ = net::parse_chunks(&bytes);
    }
}
