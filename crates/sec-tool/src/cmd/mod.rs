//! Subcommands. Each module owns its arguments and returns a [`Report`](crate::out::Report).

pub mod aka;
pub mod akma;
pub mod cipher;
pub mod eap;
pub mod eps;
pub mod g5;
pub mod kdf;
pub mod milenage;
pub mod mobility;
pub mod n3gpp;
pub mod nas;
#[cfg(feature = "pcap-ngap")]
pub mod pcap;
pub mod selftest;
pub mod sor_upu;
pub mod suci;
pub mod tuak;
