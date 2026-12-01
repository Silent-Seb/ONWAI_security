//! Shared building blocks of the ONWAI_security workspace: secret byte types, the 3GPP key derivation function,
//! PLMN / SN id types, hex helpers and a random-number trait.
//!
//! * [`mod@kdf`]: the generic KDF of TS 33.220 Annex B.2.0 (`HMAC-SHA-256(Key, FC‖P0‖L0‖P1‖L1…)`) that every key
//!   derivation of TS 33.401 (FC 0x10-0x1F), TS 33.402 (0x20-0x2F) and TS 33.501 (0x69-0x79, 0x7B-0x7D, 0x83-0x84)
//!   builds on.
//! * [`secret`]: zeroizing, constant-time-comparable, non-printing key containers.
//! * [`plmn`]: MCC/MNC and the 3-octet SN id of TS 33.401 Annex A.2.
//! * [`hex`]: lower-case hex encoding and strict decoding (used by the tool and the tests).
//! * [`value`]: the public 128-bit values RAND and AUTN.
//! * [`rng`]: the [`Rng`](rng::Rng) trait used wherever randomness is needed, so tests can inject fixed values.
#![forbid(unsafe_code)]

pub mod error;
pub mod hex;
pub mod kdf;
pub mod plmn;
pub mod rng;
pub mod secret;
pub mod value;

pub use error::Error;
pub use kdf::{Fc, KdfInput, kdf};
pub use plmn::{Plmn, SnId};
pub use secret::{Key128, Key256, Secret};
pub use value::{Autn, Rand};
