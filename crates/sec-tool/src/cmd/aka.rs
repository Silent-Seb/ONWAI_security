//! `onwai-sec aka …`: authentication vectors, AUTN checks and re-synchronisation (TS 33.102 §6.3) for Milenage and TUAK.

use clap::{Args, Subcommand, ValueEnum};
use sec_aka::{
    AkaAlgorithm,
    auc::Auc,
    autn::{Auts, parse_autn, separation_bit, xor6},
    milenage::{Milenage, Opc, derive_opc},
    tuak::{Top, Topc, Tuak, TuakConfig, derive_topc},
};
use sec_core::{Autn, Key128, Rand, hex};
use subtle::ConstantTimeEq;

use crate::out::Report;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum Alg {
    Milenage,
    Tuak,
}

/// The algorithm set and its secrets, shared by the `aka` subcommands.
#[derive(Debug, Args)]
pub struct AlgArgs {
    /// Algorithm set.
    #[arg(long, value_enum, default_value = "milenage")]
    alg: Alg,
    /// Subscriber key K, 16 octets hex.
    #[arg(long)]
    k: String,
    /// Milenage: OP (16 octets hex).
    #[arg(long)]
    op: Option<String>,
    /// Milenage: OPc (16 octets hex).
    #[arg(long)]
    opc: Option<String>,
    /// TUAK: TOP (32 octets hex).
    #[arg(long)]
    top: Option<String>,
    /// TUAK: TOPc (32 octets hex).
    #[arg(long)]
    topc: Option<String>,
    /// TUAK: RES length in bits (32, 64 or 128; MAC is 64 and CK/IK 128 bits as TS 33.102 §6.3.7 requires).
    #[arg(long, default_value_t = 64)]
    res_bits: usize,
    /// TUAK: Keccak iterations.
    #[arg(long, default_value_t = 1)]
    iterations: u32,
}

pub(crate) fn algorithm(a: &AlgArgs) -> Result<Box<dyn AkaAlgorithm>, String> {
    let k = Key128::from_hex(&a.k, "K").map_err(|e| format!("--k: {e}"))?;
    match a.alg {
        Alg::Milenage => {
            if a.top.is_some() || a.topc.is_some() {
                return Err("--top/--topc belong to --alg tuak".into());
            }
            let opc = match (&a.opc, &a.op) {
                (Some(_), Some(_)) => return Err("give --op or --opc, not both".into()),
                (Some(o), None) => Opc::from_hex(o).map_err(|e| format!("--opc: {e}"))?,
                (None, Some(o)) => derive_opc(
                    &k,
                    &Key128::from_hex(o, "OP").map_err(|e| format!("--op: {e}"))?,
                ),
                (None, None) => return Err("--alg milenage needs --op or --opc".into()),
            };
            Ok(Box::new(Milenage::new(&k, &opc)))
        }
        Alg::Tuak => {
            if a.op.is_some() || a.opc.is_some() {
                return Err("--op/--opc belong to --alg milenage".into());
            }
            let cfg = TuakConfig {
                res_len: a.res_bits / 8,
                iterations: a.iterations,
                ..TuakConfig::AKA
            };
            let topc = match (&a.topc, &a.top) {
                (Some(_), Some(_)) => return Err("give --top or --topc, not both".into()),
                (Some(t), None) => Topc::from_hex(t).map_err(|e| format!("--topc: {e}"))?,
                (None, Some(t)) => derive_topc(
                    k.expose(),
                    &Top::from_hex(t).map_err(|e| format!("--top: {e}"))?,
                    a.iterations,
                )
                .map_err(|e| e.to_string())?,
                (None, None) => return Err("--alg tuak needs --top or --topc".into()),
            };
            let aka = Tuak::new(k.expose(), &topc, cfg)
                .and_then(Tuak::into_aka)
                .map_err(|e| e.to_string())?;
            Ok(Box::new(aka))
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum AkaCommand {
    /// AuC: generate an authentication vector (RAND, XRES, CK, IK, AUTN) for a given SQN and AMF.
    Vector {
        #[command(flatten)]
        alg: AlgArgs,
        /// RAND, 16 octets hex.
        #[arg(long)]
        rand: String,
        /// SQN, 6 octets hex.
        #[arg(long)]
        sqn: String,
        /// AMF, 2 octets hex (bit 0 = separation bit; 8000 for EPS/5G).
        #[arg(long, default_value = "8000")]
        amf: String,
    },
    /// USIM: check an AUTN (separation bit, MAC) and show SQN, RES, CK, IK. Freshness needs USIM state and is not checked.
    Autn {
        #[command(flatten)]
        alg: AlgArgs,
        /// RAND, 16 octets hex.
        #[arg(long)]
        rand: String,
        /// AUTN, 16 octets hex.
        #[arg(long)]
        autn: String,
    },
    /// USIM: build the AUTS of a synchronisation failure from SQNMS.
    Auts {
        #[command(flatten)]
        alg: AlgArgs,
        /// RAND of the rejected request, 16 octets hex.
        #[arg(long)]
        rand: String,
        /// SQNMS, 6 octets hex.
        #[arg(long)]
        sqn_ms: String,
    },
    /// AuC: verify an AUTS and recover SQNMS.
    Resync {
        #[command(flatten)]
        alg: AlgArgs,
        /// RAND of the rejected request, 16 octets hex.
        #[arg(long)]
        rand: String,
        /// AUTS, 14 octets hex.
        #[arg(long)]
        auts: String,
    },
}

pub fn run(c: &AkaCommand) -> Result<Report, String> {
    match c {
        AkaCommand::Vector {
            alg,
            rand,
            sqn,
            amf,
        } => {
            let rand = Rand::from_hex(rand).map_err(|e| format!("--rand: {e}"))?;
            let sqn = hex::decode_array::<6>(sqn, "SQN").map_err(|e| format!("--sqn: {e}"))?;
            let amf = hex::decode_array::<2>(amf, "AMF").map_err(|e| format!("--amf: {e}"))?;
            let q = Auc::new(algorithm(alg)?).generate(&rand, &sqn, &amf);
            let p = parse_autn(&q.autn);
            let mut r = Report::new("Authentication vector (TS 33.102 §6.3.2)");
            r.field("RAND", rand.to_hex());
            r.field("XRES", q.xres.to_hex());
            r.field("CK", q.ck.to_hex());
            r.field("IK", q.ik.to_hex());
            r.field("AUTN", q.autn.to_hex());
            r.field("SQN^AK", hex::encode(&p.sqn_xor_ak));
            r.field("AMF", hex::encode(&p.amf));
            r.field("MAC-A", hex::encode(&p.mac));
            r.field(
                "separation bit",
                u8::from(separation_bit(&p.amf)).to_string(),
            );
            Ok(r)
        }
        AkaCommand::Autn { alg, rand, autn } => {
            let algo = algorithm(alg)?;
            let rand = Rand::from_hex(rand).map_err(|e| format!("--rand: {e}"))?;
            let autn = Autn::from_hex(autn).map_err(|e| format!("--autn: {e}"))?;
            let p = parse_autn(&autn);
            let o = algo.f2345(&rand);
            let sqn = xor6(&p.sqn_xor_ak, &o.ak);
            let xmac = algo.f1(&rand, &sqn, &p.amf);
            let mac_ok = bool::from(xmac.ct_eq(&p.mac));
            let mut r = Report::new("USIM check of AUTN (TS 33.102 §6.3.3)");
            r.field("SQN^AK", hex::encode(&p.sqn_xor_ak));
            r.field("AK", hex::encode(&o.ak));
            r.field("SQN", hex::encode(&sqn));
            r.field("AMF", hex::encode(&p.amf));
            r.field(
                "separation bit",
                u8::from(separation_bit(&p.amf)).to_string(),
            );
            r.field("MAC-A (AUTN)", hex::encode(&p.mac));
            r.field("XMAC (f1)", hex::encode(&xmac));
            r.field("MAC verifies", mac_ok.to_string());
            if mac_ok {
                r.field("RES", o.res.to_hex());
                r.field("CK", o.ck.to_hex());
                r.field("IK", o.ik.to_hex());
                r.field(
                    "note",
                    "SQN freshness not checked (needs the USIM's sequence-number state)",
                );
                Ok(r)
            } else {
                Err(format!(
                    "MAC failure (XMAC {} != MAC {})",
                    hex::encode(&xmac),
                    hex::encode(&p.mac)
                ))
            }
        }
        AkaCommand::Auts { alg, rand, sqn_ms } => {
            let algo = algorithm(alg)?;
            let rand = Rand::from_hex(rand).map_err(|e| format!("--rand: {e}"))?;
            let sqn_ms =
                hex::decode_array::<6>(sqn_ms, "SQNMS").map_err(|e| format!("--sqn-ms: {e}"))?;
            let conc = xor6(&sqn_ms, &algo.f5_star(&rand));
            let mac_s = algo.f1_star(&rand, &sqn_ms, &[0, 0]);
            let mut r = Report::new("AUTS (TS 33.102 §6.3.3)");
            r.field("Conc(SQNMS)", hex::encode(&conc));
            r.field("MAC-S", hex::encode(&mac_s));
            r.field("AUTS", Auts::new(&conc, &mac_s).to_hex());
            Ok(r)
        }
        AkaCommand::Resync { alg, rand, auts } => {
            let rand = Rand::from_hex(rand).map_err(|e| format!("--rand: {e}"))?;
            let auts = Auts::from_hex(auts).map_err(|e| format!("--auts: {e}"))?;
            let sqn_ms = Auc::new(algorithm(alg)?)
                .resync(&rand, &auts)
                .map_err(|e| e.to_string())?;
            let mut r = Report::new("Re-synchronisation (TS 33.102 §6.3.5)");
            r.field("SQNMS", hex::encode(&sqn_ms));
            r.field("MAC-S verifies", "true");
            Ok(r)
        }
    }
}
