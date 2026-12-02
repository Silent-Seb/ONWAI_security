//! `onwai-sec akma …`: AKMA key derivations (TS 33.535).

use clap::{Args, Subcommand};
use sec_5gs::{
    Supi,
    akma::{
        AKid, Kakma, UaProtocol, a_tid_input, af_id, derive_anchor, kaf, kaf_input, kakma_input,
    },
    keys::Kausf,
};
use sec_core::hex;

use super::eps::h;
use crate::out::Report;

/// AKMA commands.
#[derive(Debug, Subcommand)]
pub enum AkmaCommand {
    /// KAKMA, A-TID and the A-KID from KAUSF and the SUPI (what the AUSF and the UE derive after primary authentication).
    Anchor(AnchorArgs),
    /// KAF for an application function from KAKMA (what the AAnF and the UE derive).
    Kaf(KafArgs),
    /// Decodes an A-KID from its CBOR form (TS 33.535 Annex D.3.5).
    Akid(AkidArgs),
}

/// `akma anchor` arguments.
#[derive(Debug, Args)]
pub struct AnchorArgs {
    /// KAUSF, 32 octets hex.
    #[arg(long)]
    kausf: String,
    /// The SUPI (IMSI digits or NAI): the same text as in the KAMF derivation.
    #[arg(long)]
    supi: String,
    /// The routing identifier RID the UDM gave the AUSF.
    #[arg(long, default_value = "0")]
    rid: String,
    /// The home network identifier for the A-KID (text; its format is not defined in the local specifications).
    #[arg(long, default_value = "")]
    hplmn: String,
}

/// `akma kaf` arguments.
#[derive(Debug, Args)]
pub struct KafArgs {
    /// KAKMA, 32 octets hex.
    #[arg(long)]
    kakma: String,
    /// The FQDN of the application function.
    #[arg(long)]
    fqdn: String,
    /// The Ua* security protocol identifier: default, tls13, oscore, dtls, tls12:CCCC, tls12-form:CCCC, or 10 hex digits.
    #[arg(long, default_value = "default")]
    ua: String,
}

/// `akma akid` arguments.
#[derive(Debug, Args)]
pub struct AkidArgs {
    /// The CBOR encoding, hex.
    #[arg(long)]
    cbor: String,
}

/// Runs a subcommand.
pub fn run(c: &AkmaCommand, explain: bool) -> Result<Report, String> {
    match c {
        AkmaCommand::Anchor(a) => {
            let kausf = Kausf::new(h(&a.kausf, "KAUSF", "--kausf")?);
            let supi = Supi::parse(&a.supi).map_err(|e| format!("--supi: {e}"))?;
            let m = derive_anchor(&kausf, &supi, &a.rid, &a.hplmn);
            let mut r = Report::new("AKMA anchor key and key identifier (TS 33.535 A.2, A.3)");
            if explain {
                r.field(
                    "S of KAKMA (FC 0x80)",
                    hex::encode(&kakma_input(&supi).s().map_err(|e| e.to_string())?),
                );
                r.field(
                    "S of A-TID (FC 0x81)",
                    hex::encode(&a_tid_input(&supi).s().map_err(|e| e.to_string())?),
                );
            }
            r.field("KAKMA", m.kakma.to_hex());
            r.field("A-TID", m.a_kid.a_tid.to_hex());
            r.field("A-KID (CBOR)", hex::encode(&m.a_kid.to_cbor()));
            Ok(r)
        }
        AkmaCommand::Kaf(a) => {
            let k = Kakma::new(h(&a.kakma, "KAKMA", "--kakma")?);
            let ua = UaProtocol::parse(&a.ua).map_err(|e| format!("--ua: {e}"))?;
            let id = af_id(&a.fqdn, ua);
            let mut r = Report::new("AKMA application key (TS 33.535 A.4)");
            r.field("AF_ID", hex::encode(&id));
            if explain {
                r.field(
                    "S of KAF (FC 0x82)",
                    hex::encode(&kaf_input(&id).s().map_err(|e| e.to_string())?),
                );
            }
            r.field("KAF", kaf(&k, &id).to_hex());
            Ok(r)
        }
        AkmaCommand::Akid(a) => {
            let b = hex::decode(&a.cbor).map_err(|e| format!("--cbor: {e}"))?;
            let k = AKid::from_cbor(&b).map_err(|e| e.to_string())?;
            let mut r = Report::new("A-KID (TS 33.535 Annex D.3.5)");
            r.field("RID", k.rid);
            r.field("A-TID", k.a_tid.to_hex());
            r.field("home network identifier", k.hplmn_id);
            Ok(r)
        }
    }
}
