//! 5G system authentication and key management (TS 33.501).
//!
//! * [`snn`]: the serving network name `5G:mnc…​.mcc….3gppnetwork.org` (TS 24.501 9.12.1).
//! * [`annex_a`]: every key derivation of TS 33.501 Annex A (FC 0x69-0x79, 0x7B-0x7D, 0x83, 0x84) as a typed function with an
//!   `*_input` companion returning the exact KDF input.
//! * [`keys`]: one type per key of the hierarchy (KAUSF, KSEAF, KAMF, KgNB, NH, KN3IWF, …).
//! * [`hierarchy`]: the AMF / UE view of the KgNB, NH and NCC chain for handover.
//!
//! The authentication procedures themselves (5G AKA with the ARPF, AUSF, SEAF and UE roles, EAP-AKA') follow in steps 7 and 8
//! of the README checklist; SUCI is in `sec-suci`.
#![forbid(unsafe_code)]

pub mod annex_a;
mod error;
pub mod hierarchy;
pub mod keys;
pub mod snn;
pub mod supi;

pub use error::Error;
pub use snn::SnName;
