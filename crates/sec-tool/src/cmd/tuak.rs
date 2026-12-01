//! `onwai-sec tuak`: the TUAK functions of TS 35.231 at any of the specified sizes.

use clap::Args;
use sec_aka::tuak::{Top, Topc, Tuak, TuakConfig, derive_topc};
use sec_core::{Rand, hex};

use crate::out::Report;

/// Computes TOPc, f1, f1*, f2, f3, f4, f5 and f5* (TS 35.231). K is 16 or 32 octets; give `--top` or `--topc`.
#[derive(Debug, Args)]
pub struct TuakArgs {
    /// Subscriber key K, 16 or 32 octets hex.
    #[arg(long)]
    k: String,
    /// Operator variant field TOP, 32 octets hex (TOPc is derived from it).
    #[arg(long, conflicts_with = "topc", required_unless_present = "topc")]
    top: Option<String>,
    /// TOPc, 32 octets hex.
    #[arg(long)]
    topc: Option<String>,
    /// RAND, 16 octets hex.
    #[arg(long)]
    rand: String,
    /// SQN, 6 octets hex (for f1 and f1*; for f1* this is SQNMS).
    #[arg(long, requires = "amf")]
    sqn: Option<String>,
    /// AMF, 2 octets hex.
    #[arg(long, requires = "sqn")]
    amf: Option<String>,
    /// Length of MAC-A / MAC-S in bits: 64, 128 or 256 (only 64 is allowed in 3GPP systems).
    #[arg(long, default_value_t = 64)]
    mac_bits: usize,
    /// Length of RES in bits: 32, 64, 128 or 256.
    #[arg(long, default_value_t = 64)]
    res_bits: usize,
    /// Length of CK in bits: 128 or 256.
    #[arg(long, default_value_t = 128)]
    ck_bits: usize,
    /// Length of IK in bits: 128 or 256.
    #[arg(long, default_value_t = 128)]
    ik_bits: usize,
    /// Number of Keccak iterations (>= 1).
    #[arg(long, default_value_t = 1)]
    iterations: u32,
}

pub fn run(a: &TuakArgs, explain: bool) -> Result<Report, String> {
    let k = hex::decode(&a.k).map_err(|e| format!("--k: {e}"))?;
    let rand = Rand::from_hex(&a.rand).map_err(|e| format!("--rand: {e}"))?;
    let cfg = TuakConfig {
        k_len: k.len(),
        mac_len: a.mac_bits / 8,
        res_len: a.res_bits / 8,
        ck_len: a.ck_bits / 8,
        ik_len: a.ik_bits / 8,
        iterations: a.iterations,
    };
    let topc = match (&a.topc, &a.top) {
        (Some(t), _) => Topc::from_hex(t).map_err(|e| format!("--topc: {e}"))?,
        (None, Some(t)) => derive_topc(
            &k,
            &Top::from_hex(t).map_err(|e| format!("--top: {e}"))?,
            a.iterations,
        )
        .map_err(|e| e.to_string())?,
        (None, None) => unreachable!("clap requires --top or --topc"),
    };
    let t = Tuak::new(&k, &topc, cfg).map_err(|e| e.to_string())?;

    let mut r = Report::new("TUAK (TS 35.231)");
    if explain {
        r.field("config", format!("{cfg:?}"));
    }
    r.field("TOPc", topc.to_hex());
    if let (Some(s), Some(am)) = (&a.sqn, &a.amf) {
        let sqn = hex::decode_array::<6>(s, "SQN").map_err(|e| format!("--sqn: {e}"))?;
        let amf = hex::decode_array::<2>(am, "AMF").map_err(|e| format!("--amf: {e}"))?;
        r.field("f1  MAC-A", hex::encode(&t.f1(&rand, &sqn, &amf)));
        r.field("f1* MAC-S", hex::encode(&t.f1_star(&rand, &sqn, &amf)));
    }
    let f = t.f2345(&rand);
    r.field("f2  RES", hex::encode(&f.res));
    r.field("f3  CK", hex::encode(&f.ck));
    r.field("f4  IK", hex::encode(&f.ik));
    r.field("f5  AK", hex::encode(&f.ak));
    r.field("f5* AK", hex::encode(&t.f5_star(&rand)));
    Ok(r)
}
