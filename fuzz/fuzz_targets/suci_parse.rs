//! The SUCI parsers (binary 5GS mobility identity, LV-E, `suci-0-…` text, NAI form) and de-concealment: no panic on any input; an accepted
//! SUCI re-encodes to the binary form and parses back to itself; de-concealing arbitrary scheme output with a fixed key fails cleanly.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sec_suci::{PrivateKey, Suci, deconceal};

fuzz_target!(|data: &[u8]| {
    let keys = [PrivateKey::new([7; 32]), PrivateKey::new([0x24; 32])];
    for parsed in [Suci::from_mobile_identity(data), Suci::from_lv_e(data)] {
        if let Ok(s) = parsed {
            assert_eq!(Suci::from_mobile_identity(&s.to_mobile_identity()).expect("re-encoded SUCI must parse"), s);
            for k in &keys {
                let _ = deconceal(&s, Some(k));
            }
            let _ = deconceal(&s, None);
        }
    }
    if let Ok(text) = core::str::from_utf8(data) {
        if let Ok(s) = text.parse::<Suci>() {
            assert_eq!(Suci::from_mobile_identity(&s.to_mobile_identity()).expect("re-encoded SUCI must parse"), s);
            let _ = (s.to_string(), s.to_nai(), s.to_sbi_string());
        }
        let _ = Suci::from_nai_with_mnc_len(text, Some(2));
        let _ = Suci::from_nai_with_mnc_len(text, Some(3));
    }
    let _ = sec_suci::ecies::decrypt(sec_suci::Profile::A, &keys[0], data);
    let _ = sec_suci::ecies::decrypt(sec_suci::Profile::B, &keys[1], data);
});
