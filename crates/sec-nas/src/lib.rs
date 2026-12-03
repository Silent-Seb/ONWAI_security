//! NAS security: the security header, NAS COUNT handling, the MAC input and ciphering of 5GS (TS 24.501) and EPS (TS 24.301) NAS
//! messages, with the algorithms of `sec-ciphers`.
//!
//! * [`count`]: the 24-bit NAS COUNT (`NAS OVERFLOW ‖ NAS SQN`), its estimation at the receiver and the wrap-around rule.
//! * [`header`]: parsing of the security protected message layouts and the security header types.
//! * [`protect`]: [`protect::protect`] and [`protect::unprotect`] on one message, and the stateful [`protect::Endpoint`] (UE or
//!   network side) that keeps the two COUNTs.
//! * [`initial`]: the initial NAS messages with a NAS message container (TS 24.501 4.4.6): cleartext IEs, [`initial::wrap`], [`initial::open`].
//! * [`acceptance`]: which plain 5GMM messages the UE and the AMF process before the secure exchange is established (TS 24.501 4.4.4.2, 4.4.4.3).
//! * [`names`]: the names of the 5GMM and 5GSM message types (TS 24.501 Tables 9.7.1 and 9.7.2).
//!
//! # Rules implemented
//!
//! | rule | 5GS | EPS |
//! |---|---|---|
//! | layout of a protected message | EPD `0x7E`, security header type, MAC (4), SN (1), plain message (TS 24.501 9.1.1) | header type ‖ PD `0x7`, MAC (4), SN (1), plain message (TS 24.301 9.1, **verify**) |
//! | header types | 1 integrity, 2 integrity and ciphered, 3 integrity with new context (SMC only), 4 integrity and ciphered with new context (SMC Complete only) (TS 24.501 9.3) | the same, plus 12 for the SERVICE REQUEST (**verify**) |
//! | algorithm inputs | KEY KNASint / KNASenc, COUNT `0x00 ‖ NAS COUNT`, BEARER = NAS connection identifier (1 for 3GPP, 2 for non-3GPP access), DIRECTION 0 uplink / 1 downlink (TS 33.501 6.4.3.1, 6.4.4.1) | BEARER = 0 (TS 33.401 8.1.1) |
//! | ciphered then protected | the ciphered message and the SN are integrity protected: MAC over `SN ‖ message` (octets 7 to n, TS 24.501 4.4.3.3, 4.4.4.1) | same |
//! | COUNT at the receiver | SN from the message, overflow estimated so that the COUNT is higher than the largest accepted one; each COUNT is accepted once (TS 24.501 4.4.3.1, 4.4.3.2) | same |
//! | NIA0 / NEA0 | MAC is all zero and not checked, "ciphering" is the identity, replay protection is off, wrap-around is allowed (TS 33.501 D.1, TS 24.501 4.4.3.5) | same |
//!
//! Not implemented: the initial message without a valid security
//! context (carried in the SECURITY MODE COMPLETE) and the CONTROL PLANE SERVICE REQUEST with a CIoT small data container (see [`initial`]).
//!
//! **verify**: TS 24.301 and TS 24.007 are not in the local specification folder. The EPS layout, the PD value `0x7`, the EPD values
//! `0x7E` (5GMM) and `0x2E` (5GSM) and the EPS SERVICE REQUEST format are from memory of those documents and checked only by the
//! independent oracle written from the same memory.
#![forbid(unsafe_code)]

pub mod acceptance;
pub mod count;
mod error;
pub mod header;
pub mod initial;
pub mod names;
pub mod protect;

pub use count::NasCount;
pub use error::Error;
pub use header::{Generation, HeaderType};
pub use protect::{Connection, Endpoint, Keys, Role};
