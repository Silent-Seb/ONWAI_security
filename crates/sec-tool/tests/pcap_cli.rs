//! `onwai-sec pcap nas` on a real N2 capture (a UE simulator and a 5G core AMF, `tests/data/5g_attach.pcap`, published by its owner), on
//! the same capture converted to pcapng, and on synthetic captures for the cases the real one does not have (COUNT overflow, bundled and
//! fragmented chunks, retransmissions).
//!
//! The real capture is the check against foreign implementations: its NAS messages were protected by another UE and another AMF, so a verified
//! MAC proves our Milenage, 5G AKA, KAMF, NAS key derivation, NIA2, NEA2 and COUNT handling against them.
#![cfg(feature = "pcap-ngap")]

use std::{path::PathBuf, process::Command};

use onwai_ngap::{decode_pdu, encode_pdu, types::*};
use sec_ciphers::{CipherAlg, Direction, IntegrityAlg};
use sec_core::{Key128, hex};
use sec_nas::{Connection, Generation, HeaderType, Keys, NasCount, protect::protect};
use sec_tool::pcap::{
    Capture, KeyConfig, Outcome, analyse,
    net::{self, Chunk, FLAG_BEGIN, FLAG_END},
};
use serde_json::Value;

const KAMF: &str = "9ac6b96147fc393dd4651145ba8e90bab7dc85aa609f46521178de741e37114c";

fn real() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/5g_attach.pcap"
    ))
    .unwrap()
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("onwai-sec-pcap-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d.join(name)
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_onwai-sec"))
        .args(args)
        .output()
        .unwrap()
}

fn kamf_keys() -> KeyConfig {
    KeyConfig::parse(&format!("[[context]]\nkamf = \"{KAMF}\"\n")).unwrap()
}

#[test]
fn the_real_capture_without_keys_is_decoded_not_verified() {
    let mut c = Capture::parse(&real()).unwrap();
    let (counts, findings) = analyse(&mut c, &KeyConfig::default(), false);
    assert_eq!(
        (counts.packets, counts.ngap_messages, counts.nas_pdus),
        (111, 14, 10)
    );
    assert_eq!(counts.ngap_errors, 0);
    let plain = findings
        .iter()
        .filter(|f| f.outcome == Outcome::Plain)
        .count();
    let nokeys = findings
        .iter()
        .filter(|f| f.outcome == Outcome::NoKeys)
        .count();
    assert_eq!((plain, nokeys), (3, 7));
    assert_eq!(counts.patched_packets, 0);
}

#[test]
fn every_protected_nas_pdu_of_the_real_capture_verifies() {
    let mut c = Capture::parse(&real()).unwrap();
    let (counts, findings) = analyse(&mut c, &kamf_keys(), true);
    assert_eq!(
        (counts.nas_pdus, counts.verified, counts.mac_failed),
        (10, 7, 0)
    );
    assert_eq!(
        counts.patched_packets, 6,
        "frame 65 carries two NAS-PDUs in one packet"
    );
    let names: Vec<_> = findings
        .iter()
        .filter(|f| matches!(f.outcome, Outcome::Verified { .. }))
        .map(|f| sec_nas::names::describe_5gs(f.plain.as_ref().unwrap()))
        .collect();
    assert_eq!(
        names,
        [
            "5GMM Security mode command",
            "5GMM Security mode complete",
            "5GMM Registration accept",
            "5GMM Registration complete",
            "5GMM UL NAS transport",
            "5GMM Configuration update command",
            "5GMM DL NAS transport",
        ]
    );
    // the COUNTs run 0 (SMC), 1, 2, 3 downlink and 0, 1, 2 uplink
    let counts_seen: Vec<(&str, u32)> = findings
        .iter()
        .filter_map(|f| match f.outcome {
            Outcome::Verified { count, .. } => Some((f.direction, count.value())),
            _ => None,
        })
        .collect();
    assert_eq!(
        counts_seen,
        [
            ("downlink", 0),
            ("uplink", 0),
            ("downlink", 1),
            ("uplink", 1),
            ("uplink", 2),
            ("downlink", 2),
            ("downlink", 3)
        ]
    );
}

#[test]
fn the_patched_copy_is_a_valid_capture_with_plain_nas_and_untouched_other_packets() {
    let input = real();
    let mut c = Capture::parse(&input).unwrap();
    let original: Vec<_> = Capture::parse(&input)
        .unwrap()
        .packets()
        .map(|p| p.data.clone())
        .collect();
    analyse(&mut c, &kamf_keys(), true);
    let out = c.to_bytes();
    assert_ne!(out, input);
    let mut again = Capture::parse(&out).unwrap();
    assert_eq!(again.packets().count(), 111);
    // unmodified packets are byte-identical; modified ones have a valid SCTP checksum and correct IP lengths
    let mut changed = 0;
    for (p, o) in again.packets().zip(&original) {
        if &p.data == o {
            continue;
        }
        changed += 1;
        let loc = net::locate_sctp(p.link_type, &p.data).expect("an SCTP packet");
        assert!(net::checksum_ok(&loc.sctp), "frame {}", p.number);
        assert_eq!(p.orig_len as usize, p.data.len());
    }
    assert_eq!(changed, 6);
    // every SCTP packet of the original has a valid checksum (so the checksum code agrees with the capture's)
    for p in Capture::parse(&input).unwrap().packets() {
        if let Some(loc) = net::locate_sctp(p.link_type, &p.data) {
            assert!(
                net::checksum_ok(&loc.sctp),
                "original frame {} fails our CRC32c",
                p.number
            );
        }
    }
    // reading the copy without any key: every NAS-PDU is now a plain message, and the NGAP still decodes
    let (counts, findings) = analyse(&mut again, &KeyConfig::default(), false);
    assert_eq!((counts.nas_pdus, counts.ngap_errors), (10, 0));
    assert!(
        findings.iter().all(|f| f.outcome == Outcome::Plain),
        "{findings:?}"
    );
}

#[test]
fn explicit_keys_and_algorithms_give_the_same_result_and_wrong_keys_fail_cleanly() {
    // the keys derived from KAMF for NEA2 / NIA2 (A.8), as `onwai-sec 5g nas-keys` prints them
    let nas = run(&[
        "--json", "5g", "nas-keys", "--kamf", KAMF, "--enc", "2", "--int", "2",
    ]);
    let v: Value = serde_json::from_slice(&nas.stdout).unwrap();
    let toml = format!(
        "[[context]]\nknas_int = \"{}\"\nknas_enc = \"{}\"\nint_alg = 2\nenc_alg = 2\n",
        v["KNASint"].as_str().unwrap(),
        v["KNASenc"].as_str().unwrap()
    );
    let mut c = Capture::parse(&real()).unwrap();
    let (counts, _) = analyse(&mut c, &KeyConfig::parse(&toml).unwrap(), false);
    assert_eq!((counts.verified, counts.mac_failed), (7, 0));

    let wrong = format!("[[context]]\nkamf = \"{}\"\n", "00".repeat(32));
    let mut c = Capture::parse(&real()).unwrap();
    let before = c.to_bytes();
    let (counts, findings) = analyse(&mut c, &KeyConfig::parse(&wrong).unwrap(), true);
    assert_eq!(counts.verified, 0);
    assert!(counts.mac_failed >= 1);
    assert!(findings.iter().any(|f| f.outcome == Outcome::MacFailed));
    assert_eq!(
        c.to_bytes(),
        before,
        "nothing is rewritten when nothing verifies"
    );
}

#[test]
fn key_file_errors_are_reported() {
    for (text, needle) in [
        ("[[context]]\n", "kamf or knas_int"),
        ("[[context]]\nkamf = \"00\"\n", "kamf"),
        ("[[context]]\nkamf = \"zz\"\n", "kamf"),
        (
            &format!(
                "[[context]]\nkamf = \"{KAMF}\"\nknas_int = \"{}\"\n",
                "00".repeat(16)
            ),
            "not both",
        ),
        (
            "[[context]]\nknas_int = \"00000000000000000000000000000000\"\nint_alg = 9\n",
            "algorithm",
        ),
        ("not toml [", "key file"),
    ] {
        let e = KeyConfig::parse(text).unwrap_err();
        assert!(e.contains(needle), "{text:?} -> {e}");
    }
    // selectors: a context for another UE does not apply
    let other = KeyConfig::parse(&format!(
        "[[context]]\nran_ue_ngap_id = 99\nkamf = \"{KAMF}\"\n"
    ))
    .unwrap();
    let mut c = Capture::parse(&real()).unwrap();
    let (counts, _) = analyse(&mut c, &other, false);
    assert_eq!(counts.verified, 0);
    let mine = KeyConfig::parse(&format!(
        "[[context]]\nran_ue_ngap_id = 1\nkamf = \"{KAMF}\"\n"
    ))
    .unwrap();
    let mut c = Capture::parse(&real()).unwrap();
    assert_eq!(analyse(&mut c, &mine, false).0.verified, 7);
}

#[test]
fn the_command_writes_a_new_file_and_never_touches_the_input() {
    let input = tmp("in.pcap");
    std::fs::write(&input, real()).unwrap();
    let keys = tmp("keys.toml");
    std::fs::write(&keys, format!("[[context]]\nkamf = \"{KAMF}\"\n")).unwrap();
    let out = tmp("out.pcap");
    let _ = std::fs::remove_file(&out);
    let (i, k, o) = (
        input.to_str().unwrap(),
        keys.to_str().unwrap(),
        out.to_str().unwrap(),
    );
    let r = run(&["--json", "pcap", "nas", "--in", i, "--keys", k, "--out", o]);
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    let v: Value = serde_json::from_slice(&r.stdout).unwrap();
    assert_eq!(v["counts"]["verified"], 7);
    assert_eq!(v["counts"]["patched_packets"], 6);
    assert_eq!(
        std::fs::read(&input).unwrap(),
        real(),
        "the input is unchanged"
    );
    assert!(out.exists());
    // refuses to overwrite the input, or an existing output
    let same = run(&["pcap", "nas", "--in", i, "--keys", k, "--out", i, "--force"]);
    assert_eq!(same.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&same.stderr).contains("never modified"));
    assert_eq!(std::fs::read(&input).unwrap(), real());
    let exists = run(&["pcap", "nas", "--in", i, "--keys", k, "--out", o]);
    assert_eq!(exists.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&exists.stderr).contains("--force"));
    assert!(
        run(&["pcap", "nas", "--in", i, "--keys", k, "--out", o, "--force"])
            .status
            .success()
    );
    // wrong keys: exit code 1, but the report is printed
    let bad = tmp("bad.toml");
    std::fs::write(
        &bad,
        format!("[[context]]\nkamf = \"{}\"\n", "11".repeat(32)),
    )
    .unwrap();
    let r = run(&["pcap", "nas", "--in", i, "--keys", bad.to_str().unwrap()]);
    assert_eq!(r.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&r.stdout).contains("MAC FAILED"));
    // the text output names the messages
    let text = run(&["pcap", "nas", "--in", i, "--keys", k]);
    let t = String::from_utf8_lossy(&text.stdout);
    assert!(
        t.contains("Security mode command") && t.contains("PDU session")
            || t.contains("DL NAS transport"),
        "{t}"
    );
    // an unreadable or garbage input is an error, not a crash
    let junk = tmp("junk.pcap");
    std::fs::write(&junk, b"this is not a capture").unwrap();
    assert_eq!(
        run(&["pcap", "nas", "--in", junk.to_str().unwrap()])
            .status
            .code(),
        Some(1)
    );
    assert_eq!(
        run(&["pcap", "nas", "--in", "/nonexistent/x.pcap"])
            .status
            .code(),
        Some(1)
    );
}

// ---------------------------------------------------------------- pcapng

fn pcapng_of(classic: &Capture) -> Vec<u8> {
    let link = classic.packets().next().unwrap().link_type;
    fn block(ty: u32, body: &[u8]) -> Vec<u8> {
        let total = 12 + body.len().div_ceil(4) * 4;
        let mut v = ty.to_le_bytes().to_vec();
        v.extend_from_slice(&(total as u32).to_le_bytes());
        v.extend_from_slice(body);
        v.resize(8 + body.len().div_ceil(4) * 4, 0);
        v.extend_from_slice(&(total as u32).to_le_bytes());
        v
    }
    let mut shb = 0x1A2B_3C4Du32.to_le_bytes().to_vec();
    shb.extend_from_slice(&[1, 0, 0, 0]);
    shb.extend_from_slice(&u64::MAX.to_le_bytes());
    let mut f = block(0x0A0D_0D0A, &shb);
    let mut idb = link.to_le_bytes().to_vec(); // link type (16 bits) and reserved (16 bits)
    idb.extend_from_slice(&65535u32.to_le_bytes());
    f.extend(block(1, &idb));
    for p in classic.packets() {
        let mut epb = 0u32.to_le_bytes().to_vec();
        epb.extend_from_slice(&[0; 8]);
        epb.extend_from_slice(&(p.data.len() as u32).to_le_bytes());
        epb.extend_from_slice(&p.orig_len.to_le_bytes());
        epb.extend_from_slice(&p.data);
        f.extend(block(6, &epb));
    }
    f
}

#[test]
fn pcapng_input_gives_the_same_findings_and_a_pcapng_copy() {
    let ng = pcapng_of(&Capture::parse(&real()).unwrap());
    let mut c = Capture::parse(&ng).unwrap();
    assert_eq!(c.format(), sec_tool::pcap::Format::PcapNg);
    assert_eq!(c.packets().count(), 111);
    assert_eq!(
        c.to_bytes(),
        ng,
        "an untouched pcapng is written back identically"
    );
    let (counts, _) = analyse(&mut c, &kamf_keys(), true);
    assert_eq!(
        (counts.packets, counts.ngap_packets),
        (111, 13),
        "{counts:?}"
    );
    assert_eq!((counts.verified, counts.patched_packets), (7, 6));
    let out = c.to_bytes();
    let mut again = Capture::parse(&out).unwrap();
    assert_eq!(again.format(), sec_tool::pcap::Format::PcapNg);
    let (counts, findings) = analyse(&mut again, &KeyConfig::default(), false);
    assert_eq!(counts.nas_pdus, 10);
    assert!(findings.iter().all(|f| f.outcome == Outcome::Plain));
}

// ---------------------------------------------------------------- synthetic captures

fn keys() -> Keys {
    Keys {
        int_key: Key128::new([0x11; 16]),
        enc_key: Key128::new([0x22; 16]),
        int_alg: IntegrityAlg::Aes,
        enc_alg: CipherAlg::Aes,
    }
}

/// The UplinkNASTransport of the real capture with its NAS-PDU replaced.
fn uplink_with(nas: Vec<u8>) -> Vec<u8> {
    let c = Capture::parse(&real()).unwrap();
    let frame = c.packets().find(|p| p.number == 16).unwrap();
    let loc = net::locate_sctp(frame.link_type, &frame.data).unwrap();
    let (_, chunks) = net::parse_chunks(&loc.sctp).unwrap();
    let data = chunks
        .iter()
        .find_map(|c| c.as_data())
        .unwrap()
        .data
        .to_vec();
    let mut pdu = decode_pdu(&data).unwrap().pdu;
    let NgapPdu::InitiatingMessage(InitiatingMessage::UplinkNasTransport(m)) = &mut pdu else {
        panic!("frame 16 is an UplinkNASTransport")
    };
    m.nas_pdu = NasPdu(nas);
    encode_pdu(&pdu).unwrap()
}

fn frame(chunks: &[Chunk]) -> Vec<u8> {
    let head = [0x96, 0x4C, 0x96, 0x4C, 0xAA, 0xBB, 0xCC, 0xDD, 0, 0, 0, 0];
    let sctp = net::build_chunks(&head, chunks);
    let mut f = vec![0u8; 12];
    f.extend_from_slice(&[0x08, 0x00]);
    let ip = [
        0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, 132, 0, 0, 192, 0, 2, 2, 192, 0, 2, 1,
    ];
    let mut ip = ip.to_vec();
    let total = (ip.len() + sctp.len()) as u16;
    ip[2..4].copy_from_slice(&total.to_be_bytes());
    f.extend_from_slice(&ip);
    f.extend_from_slice(&sctp);
    let loc = net::locate_sctp(net::LINKTYPE_ETHERNET, &f).unwrap();
    net::rebuild(&f, &loc, &sctp)
}

fn data_chunk(tsn: u32, flags: u8, payload: &[u8]) -> Chunk {
    let mut v = tsn.to_be_bytes().to_vec();
    v.extend_from_slice(&[0, 0, 0, 0]);
    v.extend_from_slice(&60u32.to_be_bytes());
    v.extend_from_slice(payload);
    Chunk {
        ty: 0,
        flags,
        value: v,
    }
}

fn classic_file(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut v = 0xA1B2_C3D4u32.to_le_bytes().to_vec();
    v.extend_from_slice(&[2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    v.extend_from_slice(&65535u32.to_le_bytes());
    v.extend_from_slice(&1u32.to_le_bytes());
    for (i, f) in frames.iter().enumerate() {
        v.extend_from_slice(&(i as u32).to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&(f.len() as u32).to_le_bytes());
        v.extend_from_slice(&(f.len() as u32).to_le_bytes());
        v.extend_from_slice(f);
    }
    v
}

fn explicit() -> KeyConfig {
    KeyConfig::parse(&format!(
        "[[context]]\nknas_int = \"{}\"\nknas_enc = \"{}\"\n",
        hex::encode(&[0x11; 16]),
        hex::encode(&[0x22; 16])
    ))
    .unwrap()
}

fn nas_at(count: u32, plain: &[u8]) -> Vec<u8> {
    protect(
        Generation::Nr,
        &keys(),
        Connection::ThreeGpp,
        Direction::Uplink,
        NasCount::from_value(count).unwrap(),
        HeaderType::IntegrityProtectedAndCiphered,
        plain,
    )
    .unwrap()
}

#[test]
fn the_nas_count_follows_the_sequence_number_across_overflows() {
    let counts = [0u32, 1, 254, 255, 256, 257, 511, 512, 700];
    let mut tsn = 1;
    let frames: Vec<_> = counts
        .iter()
        .map(|&c| {
            tsn += 1;
            frame(&[data_chunk(
                tsn,
                FLAG_BEGIN | FLAG_END,
                &uplink_with(nas_at(c, &[0x7E, 0x00, 0x43, c as u8])),
            )])
        })
        .collect();
    let mut cap = Capture::parse(&classic_file(&frames)).unwrap();
    let (n, findings) = analyse(&mut cap, &explicit(), true);
    assert_eq!((n.nas_pdus, n.verified, n.mac_failed), (9, 9, 0));
    let seen: Vec<u32> = findings
        .iter()
        .map(|f| match f.outcome {
            Outcome::Verified { count, .. } => count.value(),
            ref o => panic!("{o:?}"),
        })
        .collect();
    assert_eq!(
        seen, counts,
        "the overflow counter is estimated from the SQN and the largest COUNT so far"
    );
    assert_eq!(
        findings[2].plain.as_deref(),
        Some(&[0x7E, 0x00, 0x43, 254][..])
    );
}

#[test]
fn a_nas_retransmission_with_the_same_count_still_verifies() {
    let m = uplink_with(nas_at(5, &[0x7E, 0x00, 0x43]));
    let frames = [
        frame(&[data_chunk(
            2,
            FLAG_BEGIN | FLAG_END,
            &uplink_with(nas_at(4, &[0x7E, 0x00, 0x43])),
        )]),
        frame(&[data_chunk(3, FLAG_BEGIN | FLAG_END, &m)]),
        frame(&[data_chunk(4, FLAG_BEGIN | FLAG_END, &m)]), // the same NAS message again in a new SCTP chunk
    ];
    let mut cap = Capture::parse(&classic_file(&frames)).unwrap();
    let (n, _) = analyse(&mut cap, &explicit(), true);
    assert_eq!((n.verified, n.mac_failed), (3, 0));
}

#[test]
fn bundled_chunks_are_all_rewritten_and_the_packet_stays_consistent() {
    let a = uplink_with(nas_at(0, &[0x7E, 0x00, 0x43]));
    let b = uplink_with(nas_at(1, &[0x7E, 0x00, 0x67, 1, 2, 3]));
    let sack = Chunk {
        ty: 3,
        flags: 0,
        value: vec![0, 0, 0, 9, 0, 0, 0x10, 0, 0, 0, 0, 0],
    };
    let f = frame(&[
        sack.clone(),
        data_chunk(10, FLAG_BEGIN | FLAG_END, &a),
        data_chunk(11, FLAG_BEGIN | FLAG_END, &b),
    ]);
    let mut cap = Capture::parse(&classic_file(std::slice::from_ref(&f))).unwrap();
    let (n, _) = analyse(&mut cap, &explicit(), true);
    assert_eq!((n.verified, n.patched_packets), (2, 1));
    let p = cap.packets().next().unwrap();
    let loc = net::locate_sctp(p.link_type, &p.data).unwrap();
    assert!(net::checksum_ok(&loc.sctp));
    let (_, chunks) = net::parse_chunks(&loc.sctp).unwrap();
    assert_eq!(chunks[0], sack, "other chunks are kept");
    let nas: Vec<Vec<u8>> = chunks[1..]
        .iter()
        .map(|c| {
            let NgapPdu::InitiatingMessage(InitiatingMessage::UplinkNasTransport(m)) =
                decode_pdu(c.as_data().unwrap().data).unwrap().pdu
            else {
                panic!()
            };
            m.nas_pdu.0
        })
        .collect();
    assert_eq!(
        nas,
        [vec![0x7E, 0x00, 0x43], vec![0x7E, 0x00, 0x67, 1, 2, 3]]
    );
}

#[test]
fn fragmented_messages_are_verified_but_not_rewritten_and_retransmitted_chunks_are_skipped() {
    let big = uplink_with(nas_at(
        0,
        &[[0x7E, 0x00, 0x67].as_slice(), &[7u8; 200]].concat(),
    ));
    let (first, second) = big.split_at(big.len() / 2);
    let frames = [
        frame(&[data_chunk(20, FLAG_BEGIN, first)]),
        frame(&[data_chunk(21, FLAG_END, second)]),
        frame(&[data_chunk(21, FLAG_END, second)]), // retransmission of the second fragment
    ];
    let file = classic_file(&frames);
    let mut cap = Capture::parse(&file).unwrap();
    let (n, findings) = analyse(&mut cap, &explicit(), true);
    assert_eq!(
        (
            n.fragmented,
            n.nas_pdus,
            n.verified,
            n.patched_packets,
            n.retransmissions
        ),
        (1, 1, 1, 0, 1)
    );
    assert!(matches!(
        findings[0].outcome,
        Outcome::Verified { patched: false, .. }
    ));
    assert_eq!(cap.to_bytes(), file, "the capture is unchanged");
}

#[test]
fn non_ngap_and_odd_packets_are_ignored() {
    let not_ngap = {
        let mut c = data_chunk(1, FLAG_BEGIN | FLAG_END, b"hello");
        c.value[8..12].copy_from_slice(&46u32.to_be_bytes()); // another PPID
        frame(&[c])
    };
    let garbage_ngap = frame(&[data_chunk(2, FLAG_BEGIN | FLAG_END, &[0xFF; 10])]);
    let arp = {
        let mut f = vec![0u8; 12];
        f.extend_from_slice(&[0x08, 0x06, 0, 1, 8, 0, 6, 4, 0, 1]);
        f
    };
    let file = classic_file(&[not_ngap, garbage_ngap, arp, vec![1, 2, 3]]);
    let mut cap = Capture::parse(&file).unwrap();
    let (n, findings) = analyse(&mut cap, &explicit(), true);
    assert_eq!(
        (
            n.packets,
            n.ngap_packets,
            n.ngap_messages,
            n.ngap_errors,
            n.nas_pdus
        ),
        (4, 1, 0, 1, 0)
    );
    assert!(findings.is_empty());
    assert_eq!(cap.to_bytes(), file);
}

#[test]
fn snow3g_and_zuc_contexts_verify_and_decipher_like_aes() {
    for (alg, number) in [
        (CipherAlg::Snow3g, 1u8),
        (CipherAlg::Aes, 2),
        (CipherAlg::Zuc, 3),
    ] {
        let int_alg = IntegrityAlg::from_number(number).unwrap();
        let keys = Keys {
            int_alg,
            enc_alg: alg,
            ..keys()
        };
        let plain = [0x7E, 0, 0x43, 0x55];
        let nas = protect(
            Generation::Nr,
            &keys,
            Connection::ThreeGpp,
            Direction::Uplink,
            NasCount::default(),
            HeaderType::IntegrityProtectedAndCiphered,
            &plain,
        )
        .unwrap();
        let f = frame(&[data_chunk(1, FLAG_BEGIN | FLAG_END, &uplink_with(nas))]);
        let toml = format!(
            "[[context]]\nknas_int = \"{}\"\nknas_enc = \"{}\"\nint_alg = {number}\nenc_alg = {number}\n",
            hex::encode(&[0x11; 16]),
            hex::encode(&[0x22; 16])
        );
        let mut cap = Capture::parse(&classic_file(&[f])).unwrap();
        let (n, findings) = analyse(&mut cap, &KeyConfig::parse(&toml).unwrap(), true);
        assert_eq!((n.verified, n.mac_failed), (1, 0), "algorithm {number}");
        assert_eq!(
            findings[0].plain.as_deref(),
            Some(&plain[..]),
            "algorithm {number}"
        );
    }
}

#[test]
fn a_nas_message_container_is_deciphered_and_the_inner_message_is_written() {
    // REGISTRATION REQUEST with a requested NSSAI (non-cleartext) and a UE security capability (cleartext), TS 24.501 4.4.6
    let mut full = vec![0x7E, 0x00, 0x41, 0x79, 0x00, 0x04, 0xF2, 0x01, 0x02, 0x03];
    full.extend_from_slice(&[0x2E, 0x02, 0xF0, 0xF0, 0x2F, 0x03, 0x02, 0x01, 0x01]);
    let count = NasCount::from_value(3).unwrap();
    let outer = sec_nas::initial::wrap(&keys(), Connection::ThreeGpp, count, &full).unwrap();
    let nas = protect(
        Generation::Nr,
        &keys(),
        Connection::ThreeGpp,
        Direction::Uplink,
        count,
        HeaderType::IntegrityProtected,
        &outer,
    )
    .unwrap();
    let f = frame(&[data_chunk(1, FLAG_BEGIN | FLAG_END, &uplink_with(nas))]);
    let mut cap = Capture::parse(&classic_file(&[f])).unwrap();
    let (n, findings) = analyse(&mut cap, &explicit(), true);
    assert_eq!((n.verified, n.mac_failed), (1, 0));
    assert!(matches!(
        findings[0].outcome,
        Outcome::Verified {
            container: true,
            patched: true,
            ..
        }
    ));
    assert_eq!(findings[0].plain.as_deref(), Some(&full[..]));
    // the written copy holds the full message: Wireshark decodes the requested NSSAI
    let (n2, again) = analyse(
        &mut Capture::parse(&cap.to_bytes()).unwrap(),
        &explicit(),
        false,
    );
    assert_eq!(n2.nas_pdus, 1);
    assert_eq!(again[0].plain.as_deref(), Some(&full[..]));
    assert!(matches!(again[0].outcome, Outcome::Plain));
}

#[test]
fn a_plain_message_after_the_secure_exchange_is_flagged() {
    let plain_msg = vec![0x7E, 0x00, 0x56, 0x00]; // AUTHENTICATION REQUEST-like octets: type 0x56
    let smc_complete = protect(
        Generation::Nr,
        &keys(),
        Connection::ThreeGpp,
        Direction::Uplink,
        NasCount::default(),
        HeaderType::IntegrityProtectedAndCipheredNewContext,
        &[0x7E, 0x00, 0x5E],
    )
    .unwrap();
    let frames = [
        // before the secure exchange a plain message is normal
        frame(&[data_chunk(
            1,
            FLAG_BEGIN | FLAG_END,
            &uplink_with(plain_msg.clone()),
        )]),
        frame(&[data_chunk(
            2,
            FLAG_BEGIN | FLAG_END,
            &uplink_with(smc_complete),
        )]),
        frame(&[data_chunk(
            3,
            FLAG_BEGIN | FLAG_END,
            &uplink_with(plain_msg),
        )]),
    ];
    let mut cap = Capture::parse(&classic_file(&frames)).unwrap();
    let (n, findings) = analyse(&mut cap, &explicit(), false);
    assert_eq!(
        (n.verified, n.mac_failed, n.plain_after_security),
        (1, 0, 1)
    );
    assert_eq!(findings[0].outcome, Outcome::Plain);
    assert!(matches!(findings[1].outcome, Outcome::Verified { .. }));
    assert_eq!(findings[2].outcome, Outcome::PlainAfterSecurity);
}
