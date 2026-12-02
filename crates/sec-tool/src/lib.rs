//! The reusable parts of the `onwai-sec` verification tool.
//!
//! [`selftest`] re-runs every committed known-answer vector (`vectors/*.json`, embedded in the binary) through the public API of the
//! library crates and returns a conformance table; `onwai-sec selftest` prints it, CI runs it, and the browser calculator uses the same
//! function.
#![forbid(unsafe_code)]

pub mod cli;
mod cmd;
mod out;
#[cfg(feature = "pcap-ngap")]
pub mod pcap;
pub mod selftest;
