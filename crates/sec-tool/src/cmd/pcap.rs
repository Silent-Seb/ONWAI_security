//! `onwai-sec pcap nas`: NAS messages of a 5G N2 capture (feature `pcap-ngap`).

use std::path::PathBuf;

use clap::{Args, Subcommand};
use serde_json::json;

use crate::{
    out::Report,
    pcap::{Capture, KeyConfig, Outcome, analyse, process::describe},
};

/// Capture commands.
#[derive(Debug, Subcommand)]
pub enum PcapCommand {
    /// Finds the NAS-PDUs in the NGAP messages of a capture (classic pcap or pcapng, Ethernet / Linux cooked / raw IP, SCTP PPID 60), verifies
    /// their MACs and deciphers them with the keys of a TOML file; with --out it writes a copy in which the NAS-PDUs are the plain messages
    /// (SCTP lengths and CRC32c recomputed) so that Wireshark can decode them. The input file is never modified.
    Nas(NasArgs),
}

/// `pcap nas` arguments.
#[derive(Debug, Args)]
pub struct NasArgs {
    /// The capture to read.
    #[arg(long = "in")]
    input: PathBuf,
    /// The key file (TOML, see the documentation of `KeyConfig`): [[context]] tables with kamf, or knas_int / knas_enc and the algorithms.
    /// Without it the capture is only decoded: plain NAS messages are shown, protected ones are reported as having no keys.
    #[arg(long)]
    keys: Option<PathBuf>,
    /// Write the patched copy here (a new file in the format of the input). It must not be the input.
    #[arg(long)]
    out: Option<PathBuf>,
    /// Overwrite --out if it exists.
    #[arg(long)]
    force: bool,
}

fn same_file(a: &PathBuf, b: &PathBuf) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}

fn describe_outcome(o: &Outcome) -> String {
    match o {
        Outcome::Plain => "plain NAS message".to_owned(),
        Outcome::PlainAfterSecurity => {
            "plain NAS message after the secure exchange was established: the receiver discards it (TS 24.501 4.4.4.2, 4.4.4.3)"
                .to_owned()
        }
        Outcome::Verified {
            header_type,
            count,
            patched,
            container,
        } => format!(
            "MAC ok, {}, NAS COUNT {} (overflow {}, SQN {}){}{}",
            header_type.describe(),
            count.value(),
            count.overflow,
            count.sqn,
            if *container {
                ", NAS message container deciphered"
            } else {
                ""
            },
            if *patched { ", written as plain" } else { "" }
        ),
        Outcome::MacFailed => {
            "MAC FAILED (wrong key or algorithm, a missing earlier message, or tampering)"
                .to_owned()
        }
        Outcome::NoKeys => "protected, no keys for this UE".to_owned(),
        Outcome::NoContextYet => {
            "protected, no SECURITY MODE COMMAND seen yet (algorithms unknown)".to_owned()
        }
        Outcome::Malformed(e) => format!("malformed: {e}"),
    }
}

/// Runs the command.
pub fn run(c: &PcapCommand, explain: bool) -> Result<Report, String> {
    let PcapCommand::Nas(a) = c;
    if let Some(out) = &a.out {
        if same_file(out, &a.input) {
            return Err(
                "--out is the input file: the input is never modified, give a new file".into(),
            );
        }
        if out.exists() && !a.force {
            return Err(format!(
                "{} exists (use --force to overwrite it)",
                out.display()
            ));
        }
    }
    let bytes = std::fs::read(&a.input).map_err(|e| format!("{}: {e}", a.input.display()))?;
    let mut capture = Capture::parse(&bytes).map_err(|e| format!("{}: {e}", a.input.display()))?;
    let keys = match &a.keys {
        Some(p) => KeyConfig::parse(
            &std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?,
        )?,
        None => KeyConfig::default(),
    };
    let (counts, findings) = analyse(&mut capture, &keys, a.out.is_some());
    if let Some(out) = &a.out {
        std::fs::write(out, capture.to_bytes()).map_err(|e| format!("{}: {e}", out.display()))?;
    }
    let mut r = Report::new("NAS in the NGAP messages of a capture (TS 24.501 / 33.501)");
    r.field(
        "capture",
        format!(
            "{} ({:?}, {} packets)",
            a.input.display(),
            capture.format(),
            counts.packets
        ),
    );
    for f in &findings {
        let ids = match (f.ran_ue_ngap_id, f.amf_ue_ngap_id) {
            (Some(r), Some(a)) => format!(" RAN-UE {r} AMF-UE {a}"),
            (Some(r), None) => format!(" RAN-UE {r}"),
            _ => String::new(),
        };
        let mut line = describe_outcome(&f.outcome);
        if let Some(p) = &f.plain {
            line.push_str(&format!(": {}", describe(p)));
            if explain {
                line.push_str(&format!(
                    "\n    plain NAS message: {}",
                    sec_core::hex::encode(p)
                ));
            }
        }
        r.field(
            format!("frame {} {} {}{ids}", f.frame, f.direction, f.message),
            line,
        );
    }
    r.field(
        "summary",
        format!(
            "{} NGAP messages in {} packets, {} NAS-PDUs: {} verified, {} MAC failed; {} packets rewritten{}{}{}{}",
            counts.ngap_messages,
            counts.ngap_packets,
            counts.nas_pdus,
            counts.verified,
            counts.mac_failed,
            counts.patched_packets,
            if counts.plain_after_security > 0 { format!("; {} plain message(s) after security was established", counts.plain_after_security) } else { String::new() },
            if counts.fragmented > 0 { format!("; {} fragmented message(s) verified but not rewritten", counts.fragmented) } else { String::new() },
            if counts.retransmissions > 0 { format!("; {} retransmitted chunk(s) skipped", counts.retransmissions) } else { String::new() },
            if counts.ngap_errors > 0 { format!("; {} NGAP message(s) did not decode", counts.ngap_errors) } else { String::new() },
        ),
    );
    if let Some(out) = &a.out {
        r.field("written", out.display().to_string());
    }
    r.json_value(
        "counts",
        json!({
            "packets": counts.packets, "ngap_packets": counts.ngap_packets, "ngap_messages": counts.ngap_messages,
            "nas_pdus": counts.nas_pdus, "verified": counts.verified, "mac_failed": counts.mac_failed, "plain_after_security": counts.plain_after_security,
            "patched_packets": counts.patched_packets, "fragmented": counts.fragmented, "retransmissions": counts.retransmissions,
        }),
    );
    if counts.mac_failed > 0 {
        r.mark_failed();
    }
    Ok(r)
}
