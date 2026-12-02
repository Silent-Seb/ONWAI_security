//! `onwai-sec n3gpp …`: keys and IKEv2 AUTH values of the non-3GPP access (TS 33.501 clauses 7, 7A, 7B).

use clap::{Args, Subcommand, ValueEnum};
use sec_5gs::{
    keys::Kamf,
    n3gpp::{
        self,
        eap5g::Eap5g,
        ikev2::{self, Prf},
    },
};
use sec_core::hex;
use sec_eps::eap_aka_prime::Msk;

use sec_5gs::annex_a::{AccessType, UsageType, access_key_input, tnap_key_input};

use super::eps::{count, h};
use crate::out::Report;

/// Non-3GPP access commands.
#[derive(Debug, Subcommand)]
pub enum N3gppCommand {
    /// The keys of one access type from KAMF and the uplink NAS COUNT of NAS connection 0x02 (A.9, A.22).
    Keys(KeysArgs),
    /// The IKEv2 AUTH payload value (RFC 7296 2.15) from KN3IWF (as MSK), an MSK or KTIPSec (as PSK).
    IkeAuth(IkeAuthArgs),
    /// The PMK of an AUN3 device without the 5G key hierarchy: the first 256 bits of the EAP-AKA' MSK (7B.7.2).
    Aun3Pmk(Aun3Args),
    /// Parses an EAP-5G packet envelope (the Message-Id and extensions stay raw: TS 24.502 is not local).
    Eap5g(Eap5gArgs),
}

/// The kind of access.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Access {
    /// Untrusted non-3GPP access via an N3IWF: KN3IWF (the IKEv2 MSK).
    Untrusted,
    /// Trusted non-3GPP access via a TNGF: KTNGF, KTIPSec, KTNAP, KFT.
    Trusted,
    /// N5CW device via a TWIF: KTWIF (uplink COUNT 0), KTNAP, KFT.
    N5cw,
    /// 5G-RG or FN-RG via a W-AGF: KWAGF.
    Wireline,
    /// AUN3 device with the 5G key hierarchy behind a 5G-RG: KWAGF (uplink COUNT 0) as PMK.
    Aun3,
}

/// `n3gpp keys` arguments.
#[derive(Debug, Args)]
pub struct KeysArgs {
    /// KAMF, 32 octets hex.
    #[arg(long)]
    kamf: String,
    /// Access type.
    #[arg(long, value_enum)]
    access: Access,
    /// Uplink NAS COUNT of NAS connection 0x02 (not used for n5cw and aun3, which fix it to 0).
    #[arg(long, default_value = "0")]
    ul_count: String,
}

/// The PRF of the IKE SA.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum PrfArg {
    /// PRF_HMAC_SHA1 (2).
    Sha1,
    /// PRF_HMAC_SHA2_256 (5).
    Sha256,
    /// PRF_HMAC_SHA2_384 (6).
    Sha384,
    /// PRF_HMAC_SHA2_512 (7).
    Sha512,
}

/// `n3gpp ike-auth` arguments.
#[derive(Debug, Args)]
pub struct IkeAuthArgs {
    /// The negotiated PRF.
    #[arg(long, value_enum, default_value = "sha256")]
    prf: PrfArg,
    /// The shared secret: KN3IWF (untrusted access), KTIPSec (trusted access) or an MSK, hex.
    #[arg(long)]
    secret: String,
    /// RealMessage1 (the IKE_SA_INIT request) for the initiator's AUTH, RealMessage2 (the response) for the responder's, complete with the IKE header, hex.
    #[arg(long)]
    real_message: String,
    /// The other side's nonce value (no payload header): the responder's for the initiator's AUTH, the initiator's for the responder's, hex.
    #[arg(long)]
    peer_nonce: String,
    /// SK_pi for the initiator's AUTH, SK_pr for the responder's, hex.
    #[arg(long)]
    sk_p: String,
    /// This side's ID payload without the 4-octet generic header (ID type, 3 reserved octets, identification data), hex.
    #[arg(long)]
    id_body: String,
    /// A received AUTH value to compare with (exit code 1 on mismatch), hex.
    #[arg(long)]
    expect: Option<String>,
}

/// `n3gpp aun3-pmk` arguments.
#[derive(Debug, Args)]
pub struct Aun3Args {
    /// The EAP-AKA' MSK, 64 octets hex.
    #[arg(long)]
    msk: String,
}

/// `n3gpp eap5g` arguments.
#[derive(Debug, Args)]
pub struct Eap5gArgs {
    /// The packet, hex.
    #[arg(long)]
    packet: String,
}

/// Runs a subcommand.
pub fn run(c: &N3gppCommand, explain: bool) -> Result<Report, String> {
    match c {
        N3gppCommand::Keys(a) => {
            let kamf = Kamf::new(h(&a.kamf, "KAMF", "--kamf")?);
            let ul = count(&a.ul_count, "--ul-count")?;
            let mut r = Report::new("Non-3GPP access keys (TS 33.501 A.9, A.22)");
            if explain {
                let count_used = match a.access {
                    Access::N5cw | Access::Aun3 => 0,
                    _ => ul,
                };
                if let Ok(s) = access_key_input(count_used, AccessType::NonThreeGpp).s() {
                    r.field(
                        "S of the A.9 key (FC 0x6E, access type 0x02)",
                        hex::encode(&s),
                    );
                }
                if matches!(a.access, Access::Trusted | Access::N5cw) {
                    for (name, u) in [
                        ("KTIPSec", UsageType::IpSec),
                        ("KTNAP", UsageType::Tnap),
                        ("KFT", UsageType::TnapFt),
                    ] {
                        if let Ok(s) = tnap_key_input(u).s() {
                            r.field(format!("S of {name} (A.22, FC 0x84)"), hex::encode(&s));
                        }
                    }
                }
            }
            match a.access {
                Access::Untrusted => {
                    r.field("uplink NAS COUNT (connection 0x02)", ul.to_string());
                    r.field(
                        "KN3IWF (the IKEv2 MSK)",
                        n3gpp::untrusted_access(&kamf, ul).to_hex(),
                    );
                }
                Access::Trusted => {
                    let t = n3gpp::trusted_tngf(&kamf, ul);
                    r.field("uplink NAS COUNT (connection 0x02)", ul.to_string());
                    r.field("KTNGF", t.ktngf.to_hex());
                    r.field("KTIPSec (IKEv2 PSK, usage 0x01)", t.ktipsec.to_hex());
                    r.field("KTNAP (802.11 PMK, usage 0x02)", t.ktnap.to_hex());
                    r.field("KFT (802.11 FT root, usage 0x03)", t.kft.to_hex());
                }
                Access::N5cw => {
                    let t = n3gpp::trusted_twif_n5cw(&kamf);
                    r.field("uplink NAS COUNT", "0 (no NAS over WLAN)");
                    r.field("KTWIF", t.ktwif.to_hex());
                    r.field("KTNAP (802.11 PMK, usage 0x02)", t.ktnap.to_hex());
                    r.field("KFT (802.11 FT root, usage 0x03)", t.kft.to_hex());
                }
                Access::Wireline => {
                    r.field("uplink NAS COUNT (connection 0x02)", ul.to_string());
                    r.field("KWAGF", n3gpp::wireline(&kamf, ul).to_hex());
                }
                Access::Aun3 => {
                    let (k, pmk) = n3gpp::aun3_with_hierarchy(&kamf);
                    r.field("uplink NAS COUNT", "0 (AUN3 devices have no NAS)");
                    r.field("KWAGF", k.to_hex());
                    r.field("PMK (= KWAGF)", pmk.to_hex());
                }
            }
            Ok(r)
        }
        N3gppCommand::IkeAuth(a) => {
            let prf = match a.prf {
                PrfArg::Sha1 => Prf::HmacSha1,
                PrfArg::Sha256 => Prf::HmacSha256,
                PrfArg::Sha384 => Prf::HmacSha384,
                PrfArg::Sha512 => Prf::HmacSha512,
            };
            let dec = |t: &str, f: &str| hex::decode(t).map_err(|e| format!("{f}: {e}"));
            let (secret, msg, nonce) = (
                dec(&a.secret, "--secret")?,
                dec(&a.real_message, "--real-message")?,
                dec(&a.peer_nonce, "--peer-nonce")?,
            );
            let (sk, id) = (dec(&a.sk_p, "--sk-p")?, dec(&a.id_body, "--id-body")?);
            let signed = ikev2::signed_octets(prf, &msg, &nonce, &sk, &id);
            let value = ikev2::auth_value(prf, &secret, &signed);
            let mut r = Report::new("IKEv2 AUTH payload value (RFC 7296 2.15; verify)");
            if explain {
                r.field("prf", format!("{prf:?} (transform {})", prf.id()));
                r.field(
                    "MACedID = prf(SK_p, ID body)",
                    hex::encode(&prf.compute(&sk, &id)),
                );
                r.field(
                    "key = prf(secret, \"Key Pad for IKEv2\")",
                    hex::encode(&prf.compute(&secret, ikev2::KEY_PAD)),
                );
                r.field("signed octets", hex::encode(&signed));
            }
            r.field("AUTH", hex::encode(&value));
            if let Some(e) = &a.expect {
                let got = dec(e, "--expect")?;
                if !ikev2::verify(&value, &got) {
                    return Err("AUTH does not match the expected value".into());
                }
                r.field("check", "ok");
            }
            Ok(r)
        }
        N3gppCommand::Aun3Pmk(a) => {
            let msk = Msk::new(h(&a.msk, "MSK", "--msk")?);
            let mut r = Report::new("AUN3 device without the 5G key hierarchy (TS 33.501 7B.7.2)");
            r.field(
                "PMK (first 256 bits of the MSK)",
                n3gpp::aun3_without_hierarchy(&msk).to_hex(),
            );
            Ok(r)
        }
        N3gppCommand::Eap5g(a) => {
            let b = hex::decode(&a.packet).map_err(|e| format!("--packet: {e}"))?;
            let p = Eap5g::parse(&b).map_err(|e| e.to_string())?;
            let mut r = Report::new("EAP-5G packet (TS 24.502; verify)");
            match p {
                Eap5g::Request(m) | Eap5g::Response(m) => {
                    r.field("code", if b[0] == 1 { "Request" } else { "Response" });
                    r.field("identifier", m.identifier.to_string());
                    r.field("message id", m.message_id.to_string());
                    r.field("extensions", hex::encode(&m.extensions));
                }
                Eap5g::Success { identifier } => {
                    r.field("code", "Success");
                    r.field("identifier", identifier.to_string());
                }
                Eap5g::Failure { identifier } => {
                    r.field("code", "Failure");
                    r.field("identifier", identifier.to_string());
                }
            }
            Ok(r)
        }
    }
}
