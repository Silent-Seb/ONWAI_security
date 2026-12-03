//! 5G system authentication and key management (TS 33.501).
//!
//! * [`snn`]: the serving network name `5G:mnc…​.mcc….3gppnetwork.org` (TS 24.501 9.12.1).
//! * [`annex_a`]: every key derivation of TS 33.501 Annex A (FC 0x69-0x79, 0x7B-0x7D, 0x83, 0x84) as a typed function with an
//!   `*_input` companion returning the exact KDF input.
//! * [`keys`]: one type per key of the hierarchy (KAUSF, KSEAF, KAMF, KgNB, NH, KN3IWF, …).
//! * [`akma`]: AKMA (TS 33.535): KAKMA, A-TID and the A-KID from KAUSF, KAF per application function, the AAnF.
//! * [`aka5g`]: 5G AKA with the ARPF, AUSF, SEAF and UE roles and its failure branches.
//! * [`eap_aka_prime`]: EAP-AKA' with the 5G profile (serving network name, SUPI identity, KAUSF from EMSK) and the AUSF and UE roles.
//! * [`hierarchy`]: the AMF / UE view of the KgNB, NH and NCC chain for handover.
//! * [`nas_container`]: the Intra N1 mode, S1 mode to N1 mode and N1 mode to S1 mode NAS transparent containers with their NAS MAC.
//! * [`handover`]: N2 handover (source AMF, target AMF, UE), mobility registration update and key refresh with horizontal KAMF derivation.
//! * [`interworking`]: mapping of security contexts between 5GS and EPS (clause 8.6) and the key handling of the N26 handovers and idle mode mobility.
//! * [`sor_upu`]: the AUSF and UE roles of Steering of Roaming and UE Parameters Update protection with their counters.
//! * [`sor_additional`]: the SOR additional parameters (SOR-CMCI, SOR-SNPN-SI, SOR-SNPN-SI-LS) of TS 24.501 9.11.3.51.
//! * [`ue_containers`]: the SOR transparent container and the UE parameters update transparent container (TS 24.501 9.11.3.51, 9.11.3.53A) as octet strings.
//! * [`iab`]: KIAB for the F1 interface of an IAB-node.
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
pub mod akma;
pub mod annex_a;
pub mod eap_aka_prime;
mod error;
pub mod handover;
pub mod hierarchy;
pub mod iab;
pub mod interworking;
pub mod keys;
pub mod n3gpp;
pub mod nas_container;
pub mod snn;
pub mod sor_additional;
pub mod sor_upu;
pub mod supi;
pub mod ue_containers;

pub use error::Error;
pub use snn::SnName;
pub use supi::Supi;
