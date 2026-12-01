//! `onwai-sec milenage`: the MILENAGE functions of TS 35.206.

use clap::Args;
use sec_aka::milenage::{Milenage, Opc, derive_opc};
use sec_core::{Key128, Rand, hex};

use crate::out::Report;

/// Computes OPc, f1, f1*, f2, f3, f4, f5 and f5* (TS 35.206). Give `--op` or `--opc`; `--sqn` and `--amf` together enable f1 and f1*.
#[derive(Debug, Args)]
pub struct MilenageArgs {
    /// Subscriber key K, 16 octets hex.
    #[arg(long)]
    k: String,
    /// Operator variant field OP, 16 octets hex (OPc is derived from it).
    #[arg(long, conflicts_with = "opc", required_unless_present = "opc")]
    op: Option<String>,
    /// OPc, 16 octets hex.
    #[arg(long)]
    opc: Option<String>,
    /// RAND, 16 octets hex.
    #[arg(long)]
    rand: String,
    /// SQN, 6 octets hex (for f1 and f1*; for f1* this is SQNMS).
    #[arg(long, requires = "amf")]
    sqn: Option<String>,
    /// AMF, 2 octets hex (for f1 and f1*).
    #[arg(long, requires = "sqn")]
    amf: Option<String>,
}

pub fn run(a: &MilenageArgs, explain: bool) -> Result<Report, String> {
    let k = Key128::from_hex(&a.k, "K").map_err(|e| format!("--k: {e}"))?;
    let rand = Rand::from_hex(&a.rand).map_err(|e| format!("--rand: {e}"))?;
    let opc = match (&a.opc, &a.op) {
        (Some(opc), _) => Opc::from_hex(opc).map_err(|e| format!("--opc: {e}"))?,
        (None, Some(op)) => derive_opc(
            &k,
            &Key128::from_hex(op, "OP").map_err(|e| format!("--op: {e}"))?,
        ),
        (None, None) => unreachable!("clap requires --op or --opc"),
    };
    let m = Milenage::new(&k, &opc);

    let mut r = Report::new("MILENAGE (TS 35.206)");
    r.field("OPc", opc.to_hex());
    let sqn_amf = match (&a.sqn, &a.amf) {
        (Some(s), Some(am)) => Some((
            hex::decode_array::<6>(s, "SQN").map_err(|e| format!("--sqn: {e}"))?,
            hex::decode_array::<2>(am, "AMF").map_err(|e| format!("--amf: {e}"))?,
        )),
        _ => None,
    };
    if let Some((sqn, amf)) = &sqn_amf {
        r.field("f1  MAC-A", hex::encode(&m.f1(&rand, sqn, amf)));
        r.field("f1* MAC-S", hex::encode(&m.f1_star(&rand, sqn, amf)));
    }
    let f = m.f2345(&rand);
    r.field("f2  RES", hex::encode(&f.res));
    r.field("f3  CK", f.ck.to_hex());
    r.field("f4  IK", f.ik.to_hex());
    r.field("f5  AK", hex::encode(&f.ak));
    r.field("f5* AK", hex::encode(&m.f5_star(&rand)));
    if explain {
        let t = m.trace(
            &rand,
            &sqn_amf.map_or([0; 6], |s| s.0),
            &sqn_amf.map_or([0; 2], |s| s.1),
        );
        for (name, value) in t.named_hex() {
            if sqn_amf.is_none() && (name == "IN1" || name == "OUT1") {
                continue; // IN1 and OUT1 need SQN and AMF
            }
            r.field(name, value);
        }
    }
    Ok(r)
}
