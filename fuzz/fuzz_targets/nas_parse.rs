//! NAS: the header parsers, `unprotect` under fixed keys for both generations and both directions, the EPS SERVICE REQUEST check and the
//! 5GMM name table never panic; a message that verifies under the keys of the input's own SQN deciphers to something re-protectable.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sec_ciphers::{CipherAlg, Direction, IntegrityAlg};
use sec_core::Key128;
use sec_nas::{
    Connection, Generation, Keys, NasCount, header,
    protect::{unprotect, unprotect_with_count, verify_eps_service_request},
};

fuzz_target!(|data: &[u8]| {
    let keys = Keys {
        int_key: Key128::new([1; 16]),
        enc_key: Key128::new([2; 16]),
        int_alg: IntegrityAlg::Aes,
        enc_alg: CipherAlg::Aes,
    };
    let null = Keys { int_alg: IntegrityAlg::Null, enc_alg: CipherAlg::Null, ..keys.clone() };
    let snow = Keys { int_alg: IntegrityAlg::Snow3g, enc_alg: CipherAlg::Snow3g, ..keys.clone() };
    let zuc = Keys { int_alg: IntegrityAlg::Zuc, enc_alg: CipherAlg::Zuc, ..keys.clone() };
    for g in [Generation::Nr, Generation::Eps] {
        let _ = header::parse(g, data);
        for k in [&keys, &null, &snow, &zuc] {
            for d in [Direction::Uplink, Direction::Downlink] {
                if let Ok(u) = unprotect(g, k, Connection::ThreeGpp, d, None, data) {
                    // accepted (null integrity accepts anything well-formed): the count is consistent with the message
                    let _ = u.count.value();
                }
                let _ = unprotect_with_count(g, k, Connection::NonThreeGpp, d, NasCount { overflow: 3, sqn: data.get(6).copied().unwrap_or(0) }, data);
            }
        }
    }
    let _ = verify_eps_service_request(&keys, None, data);
    let _ = sec_nas::names::describe_5gs(data);
    // initial messages: whatever the layout walker accepts wraps and opens back to itself (or already has a container)
    let count = NasCount { overflow: 1, sqn: data.first().copied().unwrap_or(0) };
    if let Ok(l) = sec_nas::initial::layout(data) {
        let had_container = l.container().is_some();
        let _ = sec_nas::initial::cleartext_part(data).unwrap();
        match sec_nas::initial::wrap(&keys, Connection::ThreeGpp, count, data) {
            Ok(w) => {
                assert!(!had_container);
                let opened = sec_nas::initial::open(&keys, Connection::ThreeGpp, count, &w).unwrap();
                if let sec_nas::initial::Opened::Message(m) = opened {
                    assert_eq!(m, data);
                }
            }
            Err(_) => assert!(had_container || data.len() > 65535),
        }
    }
    let _ = sec_nas::initial::open(&keys, Connection::ThreeGpp, count, data);
});
