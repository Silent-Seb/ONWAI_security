//! `onwai-sec pcap nas`: find the NAS messages of a 5G N2 capture, verify their MACs, decipher them and write a copy of the capture in which
//! the NAS-PDUs are the plain messages, so that Wireshark can decode them.
//!
//! The pipeline per packet: link / IP / SCTP ([`net`]) → DATA chunks with PPID 60 (reassembled when fragmented) → NGAP PDU (`onwai-ngap`)
//! → every NAS-PDU of the message → [`sec_nas`] → the NGAP PDU is encoded again with the plain NAS message → the SCTP packet is rebuilt
//! with new lengths and CRC32c. Nothing is ever written to the input file; the output is a new file.
//!
//! Rules:
//!
//! * A NAS COUNT is estimated per UE (the RAN-UE-NGAP-ID of an SCTP association) and direction from the SQN and the largest COUNT accepted
//!   so far; a message that does not verify is repeated with the overflow of the largest accepted COUNT (a NAS retransmission). A SECURITY MODE
//!   COMMAND (security header type 3) starts a new context: both COUNTs restart.
//! * With `kamf` in the key file the NAS keys are derived with the algorithms the SECURITY MODE COMMAND selected (it is integrity protected
//!   but not ciphered, so those can be read first).
//! * A message that fails its MAC, has no keys, or uses SNOW 3G / ZUC (not implemented) is left exactly as it was and reported.
//! * Only SCTP messages that fit one DATA chunk are rewritten: a fragmented NGAP message is verified and reported but not patched
//!   (re-fragmenting would change the TSNs). Retransmitted DATA chunks (a TSN seen before) and truncated or IP-fragmented packets are copied
//!   unchanged.
//! * Not covered: NAS messages nested inside other IEs (the NAS message container of an initial NAS message, the source-to-target transparent
//!   container), S1AP (EPS) captures, and NGAP over anything but SCTP.

pub mod capture;
pub mod net;
pub mod process;

pub use capture::{Capture, CaptureError, Format, Packet};
pub use process::{Counts, Finding, KeyConfig, Outcome, analyse};
