//! `onwai-sec kdf`: the raw 3GPP KDF of TS 33.220 Annex B.2.0.

use clap::Args;
use sec_core::{
    Fc, Key256, hex,
    kdf::{build_s, kdf},
};

use crate::out::Report;

/// Computes `HMAC-SHA-256(key, FC ‖ P0 ‖ L0 ‖ P1 ‖ L1 …)`; the length fields are added for you.
#[derive(Debug, Args)]
pub struct KdfArgs {
    /// Key, hex (any length; 32 octets for the derivations of TS 33.401 / 33.501).
    #[arg(long)]
    key: String,
    /// FC, hex: one octet (`6d`) or `ff` followed by FC2 (`ff05`).
    #[arg(long)]
    fc: String,
    /// One input parameter, hex (repeat for P0, P1, …); `--p ""` is an empty parameter.
    #[arg(long = "p", value_name = "HEX")]
    params: Vec<String>,
    /// Also print the N least significant octets of the output (N = 1..=32).
    #[arg(long, value_name = "N")]
    lsb: Option<usize>,
    /// Also print the N most significant octets of the output (N = 1..=32).
    #[arg(long, value_name = "N")]
    msb: Option<usize>,
}

pub fn run(a: &KdfArgs, explain: bool) -> Result<Report, String> {
    let key = hex::decode(&a.key).map_err(|e| format!("--key: {e}"))?;
    let fc = Fc::from_octets(&hex::decode(&a.fc).map_err(|e| format!("--fc: {e}"))?)
        .map_err(|e| format!("--fc: {e}"))?;
    let params = a
        .params
        .iter()
        .enumerate()
        .map(|(i, p)| hex::decode(p).map_err(|e| format!("--p #{i}: {e}")))
        .collect::<Result<Vec<_>, _>>()?;
    let refs: Vec<&[u8]> = params.iter().map(Vec::as_slice).collect();

    let s = build_s(fc, &refs).map_err(|e| e.to_string())?;
    let out = kdf(&key, fc, &refs).map_err(|e| e.to_string())?;

    let mut r = Report::new("3GPP KDF (TS 33.220 Annex B.2.0): HMAC-SHA-256(key, S)");
    if explain {
        r.field("fc", format!("{fc} ({})", fc.owner()));
        r.field(
            "key",
            format!("{} ({} octets)", hex::encode(&key), key.len()),
        );
        for (i, p) in params.iter().enumerate() {
            r.field(format!("P{i}"), hex::encode(p));
            r.field(
                format!("L{i}"),
                hex::encode(&(p.len() as u16).to_be_bytes()),
            );
        }
        r.field("S", hex::encode(&s));
    }
    r.field("output", out.to_hex());
    if let Some(n) = a.lsb {
        r.field(format!("lsb{}", n * 8), truncate(&out, n, true, "--lsb")?);
    }
    if let Some(n) = a.msb {
        r.field(format!("msb{}", n * 8), truncate(&out, n, false, "--msb")?);
    }
    Ok(r)
}

/// The `n` least (`least = true`) or most significant octets of the output, as hex.
fn truncate(out: &Key256, n: usize, least: bool, flag: &str) -> Result<String, String> {
    if !(1..=32).contains(&n) {
        return Err(format!("{flag} must be 1..=32"));
    }
    let o = out.expose();
    Ok(hex::encode(if least { &o[32 - n..] } else { &o[..n] }))
}
