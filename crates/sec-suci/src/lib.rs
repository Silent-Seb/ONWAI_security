//! SUCI concealment and de-concealment (TS 33.501 clause 6.12 and Annex C).
//!
//! * [`mod@x963`]: the ANSI-X9.63 key derivation function of SECG SEC 1 v2 §3.6.1 (SHA-256), written here.
//! * [`ecies`]: the ECIES profiles A (Curve25519/X25519) and B (secp256r1, compressed ephemeral key) of Annex C.3.4 with the
//!   key split of C.3.2 (`EK ‖ ICB ‖ MK`), AES-128-CTR with a 32-bit counter and an 8-octet HMAC-SHA-256 tag.
//! * [`subscriber`]: the scheme input (packed-BCD MSIN, or the NAI username) of C.3.1.
//! * [`suci`]: the SUCI value and its three encodings: the 5GS mobile identity of TS 24.501 §9.11.3.4 (binary), the
//!   `suci-0-MCC-MNC-RI-SCHEME-KEYID-OUTPUT` text of the SBI, and the NAI form of TS 23.003 clause 28.7.3
//!   (**verify**: TS 23.003 and TS 29.503 are not local; the test data of C.4 pins the scheme-output strings).
//! * [`mod@conceal`]: [`conceal::conceal`] (UE side) and [`conceal::deconceal`] (home network, SIDF).
//!
//! The null scheme returns its input (C.2) and protects nothing. Randomness comes in through [`sec_core::rng::Rng`]; the
//! `*_with_ephemeral` functions take the ephemeral private key explicitly, which is how the C.4 test data is reproduced.
//! Not enforced: the 3000-octet-plus-input limit for proprietary schemes (C.1), because the scheme input length is not
//! known when a received SUCI is parsed; their output is carried opaquely and cannot be concealed or de-concealed here.
#![forbid(unsafe_code)]

pub mod conceal;
pub mod ecies;
pub mod error;
pub mod subscriber;
pub mod suci;
pub mod x963;

pub use conceal::{HomeNetworkKey, conceal, conceal_with_ephemeral, deconceal};
pub use ecies::{HomeNetworkPrivateKey, PrivateKey, Profile};
pub use error::Error;
pub use subscriber::Subscriber;
pub use suci::{HomeNetwork, RoutingIndicator, Scheme, Suci, SupiType};
