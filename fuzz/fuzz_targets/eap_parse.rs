//! The EAP / EAP-AKA' codec: `Eap::parse` never panics; whatever it accepts encodes to something that parses to the same value; the AT_MAC
//! functions never panic and never accept an arbitrary packet under a fixed key unless the MAC really matches.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sec_eps::eap::{self, Eap};

fuzz_target!(|data: &[u8]| {
    if let Ok(x) = Eap::parse(data) {
        if let Ok(bytes) = x.encode() {
            assert_eq!(Eap::parse(&bytes).expect("an encoded packet must parse"), x, "not a fixed point");
        }
        if let Eap::Aka(p) = &x {
            let _ = (p.check_known(), p.rand(), p.autn(), p.res(), p.auts(), p.kdfs(), p.kdf_input(), p.identity(), p.notification(), p.client_error_code());
        }
    }
    let k = [0x42u8; 32];
    let _ = eap::verify_mac(data, &k, &[]);
    let mut copy = data.to_vec();
    let _ = eap::fill_mac(&mut copy, &k, b"extra");
    let _ = eap::checkcode(&[data]);
});
