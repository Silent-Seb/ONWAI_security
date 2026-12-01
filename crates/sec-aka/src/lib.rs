//! Authentication and key agreement building blocks shared by 4G and 5G (TS 33.102 with the example algorithm sets of
//! TS 35.20x and TS 35.23x).
//!
//! * [`milenage`]: the MILENAGE functions f1, f1*, f2, f3, f4, f5, f5* and OPc (TS 35.206).
//!
//! TUAK, AUTN construction and the USIM-side checks follow in step 3 of the README checklist.
#![forbid(unsafe_code)]

pub mod milenage;

/// 48-bit sequence number SQN, most significant octet first (TS 33.102 §6.3.2).
pub type Sqn = [u8; 6];
/// 16-bit authentication management field AMF.
pub type Amf = [u8; 2];
