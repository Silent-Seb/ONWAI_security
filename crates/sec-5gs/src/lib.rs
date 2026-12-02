//! 5G system authentication and key management (TS 33.501).
//!
//! * [`snn`]: the serving network name `5G:mnc…​.mcc….3gppnetwork.org` (TS 24.501 9.12.1).
//! * [`annex_a`]: every key derivation of TS 33.501 Annex A (FC 0x69-0x79, 0x7B-0x7D, 0x83, 0x84) as a typed function with an
//!   `*_input` companion returning the exact KDF input.
//! * [`keys`]: one type per key of the hierarchy (KAUSF, KSEAF, KAMF, KgNB, NH, KN3IWF, …).
//! * [`aka5g`]: 5G AKA with the ARPF, AUSF, SEAF and UE roles and its failure branches.
//! * [`eap_aka_prime`]: EAP-AKA' with the 5G profile (serving network name, SUPI identity, KAUSF from EMSK) and the AUSF and UE roles.
//! * [`hierarchy`]: the AMF / UE view of the KgNB, NH and NCC chain for handover.
//!
//! ```
//! use sec_5gs::{SnName, annex_a::kseaf};
//! use sec_5gs::keys::Kausf;
//! use sec_core::Plmn;
//!
//! let snn = SnName::from_plmn(&Plmn::new("234", "15")?);
//! assert_eq!(snn.as_str(), "5G:mnc015.mcc234.3gppnetwork.org");
//! let anchor = kseaf(&Kausf::new([0x42; 32]), &snn);   // KSEAF, A.6
//! assert_eq!(anchor.expose().len(), 32);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! A complete run of 5G AKA with all four roles is in `examples/full_5g_aka.rs`.
//!
//! EAP-AKA' (Annex F) is in [`eap_aka_prime`]; SUCI is in `sec-suci`.
#![forbid(unsafe_code)]

pub mod aka5g;
pub mod annex_a;
pub mod eap_aka_prime;
mod error;
pub mod hierarchy;
pub mod keys;
pub mod snn;
pub mod supi;

pub use error::Error;
pub use snn::SnName;
pub use supi::Supi;
