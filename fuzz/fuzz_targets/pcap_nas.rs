//! The whole `pcap nas` pipeline on arbitrary capture files: the reader never panics, the analysis (SCTP walk, NGAP decode, NAS verification,
//! packet rewriting) never panics, and the result still reads as a capture. Seed with the real capture (fuzz/seed.py).
#![no_main]

use libfuzzer_sys::fuzz_target;
use sec_tool::pcap::{Capture, KeyConfig, analyse};

fuzz_target!(|data: &[u8]| {
    let Ok(mut capture) = Capture::parse(data) else { return };
    let untouched = capture.to_bytes();
    assert_eq!(Capture::parse(&untouched).map(|c| c.packets().count()).ok(), Some(capture.packets().count()));
    let keys = KeyConfig::parse("[[context]]\nkamf = \"9ac6b96147fc393dd4651145ba8e90bab7dc85aa609f46521178de741e37114c\"\n").expect("valid key file");
    let (_, _) = analyse(&mut capture, &keys, true);
    Capture::parse(&capture.to_bytes()).expect("the rewritten capture must read back");
});
