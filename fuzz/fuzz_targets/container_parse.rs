//! The SOR and UE parameters update transparent containers: the parsers never panic, and what they accept is a fixed point of
//! encode / parse (the contents come back octet for octet, so a MAC over them would too).
#![no_main]

use libfuzzer_sys::fuzz_target;
use sec_5gs::{
    sor_additional::SorAdditional,
    ue_containers::{SorDl, SorUl, UpuDl, UpuUl, parse_data_sets},
};

fuzz_target!(|data: &[u8]| {
    for iei in [None, Some(0x73)] {
        if let Ok(c) = SorDl::parse_ie(data, iei) {
            assert_eq!(SorDl::parse_ie(&c.to_ie(iei).unwrap(), iei).unwrap(), c);
        }
        if let Ok(c) = SorUl::parse_ie(data, iei) {
            assert_eq!(SorUl::parse_ie(&c.to_ie(iei).unwrap(), iei).unwrap(), c);
        }
        if let Ok(c) = UpuDl::parse_ie(data, iei) {
            assert_eq!(UpuDl::parse_ie(&c.to_ie(iei).unwrap(), iei).unwrap(), c);
            let _ = c.data_sets();
        }
        if let Ok(c) = UpuUl::parse_ie(data, iei) {
            assert_eq!(UpuUl::parse_ie(&c.to_ie(iei).unwrap(), iei).unwrap(), c);
        }
    }
    if let Ok(a) = SorAdditional::parse(data) {
        // what is decoded encodes to something that decodes to the same fields (superfluous octets are dropped)
        if let Ok(e) = a.encode() {
            assert_eq!(SorAdditional::parse(&e).unwrap(), a);
        }
    }
    if let Ok(c) = SorDl::parse_contents(data) {
        let _ = c.additional();
        let _ = c.plmn_list();
    }
    let _ = SorUl::parse_contents(data);
    let _ = UpuDl::parse_contents(data);
    let _ = UpuUl::parse_contents(data);
    if let Ok(sets) = parse_data_sets(data) {
        // the type is 4 bits on the wire: the parser keeps the low nibble, so only re-encoding normalised input is exact
        let _ = sec_5gs::ue_containers::encode_data_sets(&sets).unwrap();
    }
});
