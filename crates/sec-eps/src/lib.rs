//! 4G EPS authentication and key management (TS 33.401), the shared building blocks of 4G non-3GPP access (TS 33.402).
//!
//! * [`annex_a`]: every key derivation of TS 33.401 Annex A as a typed function with an `*_input` companion that returns the
//!   exact KDF input (FC and parameters) for tracing.
//! * [`keys`]: the key types of the hierarchy (KASME, KeNB, NH, KNASint, …); one type per key.
//! * [`aka`]: EPS AKA with the HSS, MME and UE roles on top of `sec-aka`.
//! * [`hierarchy`]: NAS COUNT helpers and the AS key chain with NH and NCC for handover.
//!
//! ```
//! use sec_aka::milenage::{Milenage, Opc};
//! use sec_core::{Key128, Plmn, Rand};
//! use sec_eps::aka::{Hss, Ue};
//! use sec_aka::sqn::ArraySqnPolicy;
//!
//! let k = Key128::from_hex("465b5ce8b199b49faa5f0a2ee238a6bc", "K")?;
//! let opc = Opc::from_hex("cd63cb71954a9f4e48a5994e37a02baf")?;
//! let plmn = Plmn::new("001", "01")?;
//! let rand = Rand::from_hex("23553cbe9637a89d218ae64dae47bf35")?;
//!
//! let hss = Hss::new(Milenage::new(&k, &opc));
//! let av = hss.generate(&plmn, &rand, &[0, 0, 0, 0, 0, 0x20], &[0x80, 0x00]);
//!
//! let mut ue = Ue::new(Milenage::new(&k, &opc), ArraySqnPolicy::profile());
//! let ok = ue.authenticate(&plmn, &rand, &av.autn).expect("authentic and fresh");
//! assert!(sec_eps::aka::check_res(&av.xres, &ok.res));
//! assert_eq!(ok.kasme, av.kasme);              // UE and MME hold the same KASME
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! * [`non3gpp`], [`eap`], [`eap_aka_prime`]: 4G non-3GPP access (TS 33.402): CK'/IK', the WLCP key, the emergency MSK, and the
//!   EAP-AKA' packet codec, key hierarchy and server/peer roles that 5G (`sec-5gs`) reuses.
//!
//! Not covered here: NAS message protection is in `sec-nas`.
#![forbid(unsafe_code)]

pub mod aka;
pub mod annex_a;
pub mod eap;
pub mod eap_aka_prime;
mod error;
pub mod hierarchy;
pub mod keys;
pub mod non3gpp;

pub use error::Error;
