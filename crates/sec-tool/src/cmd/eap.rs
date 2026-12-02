//! `onwai-sec eap …`: EAP-AKA' (RFC 5448 / 9048) as profiled by TS 33.402 (4G non-3GPP) and TS 33.501 Annex F (5G).

use clap::{Args, Subcommand};
use sec_5gs::{SnName, Supi, annex_a::kseaf, eap_aka_prime as five, keys::Kausf};
use sec_aka::{auc::Auc, autn::parse_autn};
use sec_core::{Autn, Rand, hex};
use sec_eps::{
    eap::{self, Eap, at},
    eap_aka_prime::{
        self as eapp, Emsk, KDF_DEFAULT, NetworkNamePolicy, Peer, PeerAction, Server, ServerEvent,
        derive_keys, mk_input,
    },
    keys::{Ck, Ik},
    non3gpp,
};

use super::{
    aka::{AlgArgs, algorithm},
    eps::{AcceptAny, h, plmn, trace},
};
use crate::out::Report;

/// EAP-AKA' commands.
#[derive(Debug, Subcommand)]
pub enum EapCommand {
    /// CK', IK' and the keys K_encr, K_aut, K_re, MSK, EMSK from CK, IK, AUTN, the network name and the identity (RFC 5448 §3.3).
    Keys(KeysArgs),
    /// Parses an EAP-AKA / EAP-AKA' packet; with --k-aut it also checks AT_MAC.
    Decode(DecodeArgs),
    /// Runs a whole exchange between an EAP server (AAA server / AUSF) and a peer (UE) and prints the packets and keys.
    Run(RunArgs),
    /// KAUSF (the 256 most significant bits of EMSK) and KSEAF (A.6) from an EMSK: for EAP-AKA', EAP-TLS and other EAP methods.
    Kausf(EmskArgs),
    /// TS 33.402 A.3: the WLCP key from the EMSK.
    WlcpKey(EmskArgs),
    /// TS 33.402 A.4: the MSK of an unauthenticated emergency session over WLAN, keyed with the IMEI octets.
    EmergencyMsk(ImeiArgs),
}

/// The network name and identity inputs shared by `keys` and `run`.
#[derive(Debug, Args)]
pub struct NameArgs {
    /// 4G: the access network identity (TS 24.302, for example `WLAN`), used as given. Exclusive with --plmn.
    #[arg(long)]
    network_name: Option<String>,
    /// 5G: the serving PLMN (MCC+MNC); the network name is the serving network name `5G:mnc…​.mcc….3gppnetwork.org`.
    #[arg(long)]
    plmn: Option<String>,
    /// The identity of the key derivation as text: 4G as sent in EAP (RFC 5448, for example `0555444333222111`).
    #[arg(long)]
    identity: Option<String>,
    /// 5G: the SUPI (IMSI digits or NAI); the identity of the key derivation is this value (Annex F.3).
    #[arg(long)]
    supi: Option<String>,
}

struct Names {
    network_name: Vec<u8>,
    identity: Vec<u8>,
    snn: Option<SnName>,
}

impl NameArgs {
    fn resolve(&self) -> Result<Names, String> {
        let (network_name, snn) = match (&self.network_name, &self.plmn) {
            (Some(n), None) => (n.as_bytes().to_vec(), None),
            (None, Some(p)) => {
                let s = SnName::from_plmn(&plmn(p)?);
                (s.as_bytes().to_vec(), Some(s))
            }
            _ => return Err("give exactly one of --network-name (4G) and --plmn (5G)".into()),
        };
        let identity = match (&self.identity, &self.supi) {
            (Some(i), None) => i.as_bytes().to_vec(),
            (None, Some(s)) => five::identity_for_key_derivation(
                &Supi::parse(s).map_err(|e| format!("--supi: {e}"))?,
            ),
            _ => {
                return Err(
                    "give exactly one of --identity (4G) and --supi (5G, Annex F.3)".into(),
                );
            }
        };
        if snn.is_some() && self.supi.is_none() {
            return Err(
                "--plmn (5G) needs --supi: the identity comes from the SUPI (Annex F.3)".into(),
            );
        }
        Ok(Names {
            network_name,
            identity,
            snn,
        })
    }
}

/// Arguments of `eap keys`.
#[derive(Debug, Args)]
pub struct KeysArgs {
    /// CK, 16 octets hex.
    #[arg(long)]
    ck: String,
    /// IK, 16 octets hex.
    #[arg(long)]
    ik: String,
    /// AUTN, 16 octets hex (its first 6 octets are SQN ⊕ AK). Exclusive with --sqn-xor-ak.
    #[arg(long)]
    autn: Option<String>,
    /// SQN ⊕ AK, 6 octets hex.
    #[arg(long)]
    sqn_xor_ak: Option<String>,
    #[command(flatten)]
    names: NameArgs,
}

/// Arguments of `eap decode`.
#[derive(Debug, Args)]
pub struct DecodeArgs {
    /// The EAP packet, hex, starting with the EAP Code octet.
    #[arg(long)]
    packet: String,
    /// K_aut, 32 octets hex: check AT_MAC (exit code 1 on mismatch).
    #[arg(long)]
    k_aut: Option<String>,
}

/// Arguments of `eap run`.
#[derive(Debug, Args)]
pub struct RunArgs {
    #[command(flatten)]
    alg: AlgArgs,
    /// RAND, 16 octets hex.
    #[arg(long)]
    rand: String,
    /// SQN, 6 octets hex.
    #[arg(long)]
    sqn: String,
    /// AMF, 2 octets hex (the separation bit is forced to 1).
    #[arg(long, default_value = "8000")]
    amf: String,
    /// EAP Identifier of the request.
    #[arg(long, default_value_t = 1)]
    identifier: u8,
    #[command(flatten)]
    names: NameArgs,
}

/// Arguments that start from an EMSK.
#[derive(Debug, Args)]
pub struct EmskArgs {
    /// EMSK, 64 octets hex.
    #[arg(long)]
    emsk: String,
    /// `kausf` only: the serving PLMN, to also derive KSEAF (A.6).
    #[arg(long)]
    plmn: Option<String>,
}

/// Arguments of `eap emergency-msk`.
#[derive(Debug, Args)]
pub struct ImeiArgs {
    /// The IMEI as text (its ASCII digits become the key). Exclusive with --imei-hex.
    #[arg(long)]
    imei: Option<String>,
    /// The key octets as hex, for another IMEI encoding (the clause does not fix one).
    #[arg(long)]
    imei_hex: Option<String>,
}

fn emsk(text: &str) -> Result<Emsk, String> {
    Ok(Emsk::new(h::<64>(text, "EMSK", "--emsk")?))
}

fn attribute_name(ty: u8) -> &'static str {
    match ty {
        at::RAND => "AT_RAND",
        at::AUTN => "AT_AUTN",
        at::RES => "AT_RES",
        at::AUTS => "AT_AUTS",
        at::PADDING => "AT_PADDING",
        at::PERMANENT_ID_REQ => "AT_PERMANENT_ID_REQ",
        at::MAC => "AT_MAC",
        at::NOTIFICATION => "AT_NOTIFICATION",
        at::ANY_ID_REQ => "AT_ANY_ID_REQ",
        at::IDENTITY => "AT_IDENTITY",
        at::FULLAUTH_ID_REQ => "AT_FULLAUTH_ID_REQ",
        at::COUNTER => "AT_COUNTER",
        at::COUNTER_TOO_SMALL => "AT_COUNTER_TOO_SMALL",
        at::NONCE_S => "AT_NONCE_S",
        at::CLIENT_ERROR_CODE => "AT_CLIENT_ERROR_CODE",
        at::KDF_INPUT => "AT_KDF_INPUT",
        at::KDF => "AT_KDF",
        at::IV => "AT_IV",
        at::ENCR_DATA => "AT_ENCR_DATA",
        at::NEXT_PSEUDONYM => "AT_NEXT_PSEUDONYM",
        at::NEXT_REAUTH_ID => "AT_NEXT_REAUTH_ID",
        at::CHECKCODE => "AT_CHECKCODE",
        at::RESULT_IND => "AT_RESULT_IND",
        at::BIDDING => "AT_BIDDING",
        _ => "unknown attribute",
    }
}

fn subtype_name(s: u8) -> &'static str {
    use eap::subtype::*;
    match s {
        CHALLENGE => "Challenge",
        AUTHENTICATION_REJECT => "Authentication-Reject",
        SYNCHRONIZATION_FAILURE => "Synchronization-Failure",
        IDENTITY => "Identity",
        NOTIFICATION => "Notification",
        REAUTHENTICATION => "Reauthentication",
        CLIENT_ERROR => "Client-Error",
        _ => "unknown subtype",
    }
}

fn keys_fields(r: &mut Report, k: &eapp::Keys) {
    r.field("K_encr", k.k_encr.to_hex());
    r.field("K_aut", k.k_aut.to_hex());
    r.field("K_re", k.k_re.to_hex());
    r.field("MSK", k.msk.to_hex());
    r.field("EMSK", k.emsk.to_hex());
}

pub fn run(c: &EapCommand, explain: bool) -> Result<Report, String> {
    match c {
        EapCommand::Keys(a) => keys(a, explain),
        EapCommand::Decode(a) => decode(a),
        EapCommand::Run(a) => run_exchange(a, explain),
        EapCommand::Kausf(a) => {
            let e = emsk(&a.emsk)?;
            let kausf = five::kausf_from_emsk(&e);
            let mut r = Report::new(
                "KAUSF from EMSK: the 256 most significant bits (TS 33.501 6.1.3.1 step 10)",
            );
            r.field("KAUSF", kausf.to_hex());
            if let Some(p) = &a.plmn {
                let snn = SnName::from_plmn(&plmn(p)?);
                r.field("SNN", snn.as_str());
                r.field("KSEAF (A.6)", kseaf(&kausf, &snn).to_hex());
            }
            Ok(r)
        }
        EapCommand::WlcpKey(a) => {
            let e = emsk(&a.emsk)?;
            let mut r = Report::new("WLCP key (TS 33.402 A.3, FC 0x21)");
            trace(&mut r, &non3gpp::wlcp_key_input(), e.expose(), explain)?;
            r.field("WLCP key", non3gpp::wlcp_key(&e).to_hex());
            Ok(r)
        }
        EapCommand::EmergencyMsk(a) => {
            let key = match (&a.imei, &a.imei_hex) {
                (Some(i), None) => i.as_bytes().to_vec(),
                (None, Some(x)) => hex::decode(x).map_err(|e| format!("--imei-hex: {e}"))?,
                _ => return Err("give exactly one of --imei and --imei-hex".into()),
            };
            let mut r = Report::new(
                "MSK for unauthenticated emergency sessions over WLAN (TS 33.402 A.4, FC 0x22)",
            );
            trace(&mut r, &non3gpp::emergency_msk_input(), &key, explain)?;
            r.field("MSK", non3gpp::emergency_msk(&key).to_hex());
            Ok(r)
        }
    }
}

fn keys(a: &KeysArgs, explain: bool) -> Result<Report, String> {
    let names = a.names.resolve()?;
    let sx: [u8; 6] = match (&a.autn, &a.sqn_xor_ak) {
        (Some(t), None) => {
            parse_autn(&Autn::from_hex(t).map_err(|e| format!("--autn: {e}"))?).sqn_xor_ak
        }
        (None, Some(t)) => h::<6>(t, "SQN xor AK", "--sqn-xor-ak")?,
        _ => return Err("give exactly one of --autn and --sqn-xor-ak".into()),
    };
    let (ck, ik) = (
        Ck::new(h::<16>(&a.ck, "CK", "--ck")?),
        Ik::new(h::<16>(&a.ik, "IK", "--ik")?),
    );
    let mut r = Report::new("EAP-AKA' keys (TS 33.402 A.2, RFC 5448 §3.3)");
    r.field("network name", String::from_utf8_lossy(&names.network_name));
    r.field("identity", String::from_utf8_lossy(&names.identity));
    if explain {
        let mut key = ck.expose().to_vec();
        key.extend_from_slice(ik.expose());
        trace(
            &mut r,
            &non3gpp::ck_ik_prime_input(&names.network_name, &sx),
            &key,
            true,
        )?;
    }
    let (ck_p, ik_p) = non3gpp::ck_ik_prime(&ck, &ik, &names.network_name, &sx);
    r.field("CK'", ck_p.to_hex());
    r.field("IK'", ik_p.to_hex());
    if explain {
        r.field(
            "PRF' key IK'|CK'",
            format!("{}{}", ik_p.to_hex(), ck_p.to_hex()),
        );
        r.field("PRF' seed S", hex::encode(&mk_input(&names.identity)));
    }
    let k = derive_keys(&ck_p, &ik_p, &names.identity);
    keys_fields(&mut r, &k);
    if let Some(snn) = &names.snn {
        let kausf: Kausf = five::kausf_from_emsk(&k.emsk);
        r.field("KAUSF (EMSK[0..256])", kausf.to_hex());
        r.field("KSEAF (A.6)", kseaf(&kausf, snn).to_hex());
    } else {
        r.field("WLCP key (33.402 A.3)", non3gpp::wlcp_key(&k.emsk).to_hex());
    }
    Ok(r)
}

fn decode(a: &DecodeArgs) -> Result<Report, String> {
    let raw = hex::decode(&a.packet).map_err(|e| format!("--packet: {e}"))?;
    let parsed = Eap::parse(&raw).map_err(|e| e.to_string())?;
    let mut r = Report::new("EAP packet (RFC 3748, RFC 4187, RFC 5448)");
    match &parsed {
        Eap::Success { identifier } => {
            r.field("code", "3 (Success)");
            r.field("identifier", identifier.to_string());
        }
        Eap::Failure { identifier } => {
            r.field("code", "4 (Failure)");
            r.field("identifier", identifier.to_string());
        }
        Eap::Other {
            code,
            identifier,
            data,
        } => {
            r.field("code", code.to_string());
            r.field("identifier", identifier.to_string());
            r.field("data", hex::encode(data));
        }
        Eap::Aka(p) => {
            r.field(
                "code",
                match p.code {
                    eap::Code::Request => "1 (Request)",
                    eap::Code::Response => "2 (Response)",
                },
            );
            r.field("identifier", p.identifier.to_string());
            r.field(
                "type",
                match p.eap_type {
                    eap::TYPE_AKA_PRIME => "50 (EAP-AKA')".to_string(),
                    t => format!("{t} (EAP-AKA)"),
                },
            );
            r.field(
                "subtype",
                format!("{} ({})", p.subtype, subtype_name(p.subtype)),
            );
            for (i, at_) in p.attributes.iter().enumerate() {
                r.field(
                    format!("attribute {i}: {} ({})", attribute_name(at_.ty), at_.ty),
                    hex::encode(&at_.value),
                );
            }
            if let Ok(Some(n)) = p.kdf_input() {
                r.field("network name", String::from_utf8_lossy(&n));
            }
            if let Ok(ks) = p.kdfs()
                && !ks.is_empty()
            {
                r.field("AT_KDF", format!("{ks:?}"));
            }
            if let Ok(Some(i)) = p.identity() {
                r.field("identity", String::from_utf8_lossy(&i));
            }
        }
    }
    if let Some(k) = &a.k_aut {
        let k_aut = h::<32>(k, "K_aut", "--k-aut")?;
        let want = eap::compute_mac(&raw, &k_aut, &[]).map_err(|e| e.to_string())?;
        let ok = eap::verify_mac(&raw, &k_aut, &[]).map_err(|e| e.to_string())?;
        r.field("AT_MAC computed", hex::encode(&want));
        r.field("AT_MAC check", if ok { "OK" } else { "FAILED" });
        if !ok {
            return Err(format!(
                "AT_MAC does not verify (computed {})",
                hex::encode(&want)
            ));
        }
    }
    Ok(r)
}

fn run_exchange(a: &RunArgs, explain: bool) -> Result<Report, String> {
    let names = a.names.resolve()?;
    let rand = Rand::from_hex(&a.rand).map_err(|e| format!("--rand: {e}"))?;
    let sqn = h::<6>(&a.sqn, "SQN", "--sqn")?;
    let amf = h::<2>(&a.amf, "AMF", "--amf")?;

    let auc = Auc::new(algorithm(&a.alg)?);
    let av = eapp::generate_av_prime(&auc, &names.network_name, &rand, &sqn, &amf);
    let (ck_p, ik_p) = (av.ck_prime.clone(), av.ik_prime.clone());
    let (mut server, request) = Server::challenge(
        av,
        &names.network_name,
        &names.identity,
        a.identifier,
        &[KDF_DEFAULT],
    )
    .map_err(|e| e.to_string())?;

    let policy = NetworkNamePolicy::Exact(names.network_name.clone());
    let mut peer = Peer::new(policy);
    let mut usim = sec_aka::usim::Usim::new(
        algorithm(&a.alg)?,
        AcceptAny(0),
        sec_aka::usim::AmfPolicy::RequireSeparationBit,
    );
    let identity = names.identity.clone();
    let PeerAction::Challenge {
        response,
        keys: ue_keys,
    } = peer
        .handle_request(&request, &mut usim, move |_| identity)
        .map_err(|e| e.to_string())?
    else {
        return Err("the UE does not accept the challenge".into());
    };
    let ServerEvent::Success {
        eap_success,
        keys: net_keys,
    } = server.handle(&response).map_err(|e| e.to_string())?
    else {
        return Err("the server does not accept the response".into());
    };
    let finish = peer.finish(&eap_success).map_err(|e| e.to_string())?;

    let mut r = Report::new(
        "EAP-AKA' exchange: server (AAA server / AUSF) and peer (UE) (RFC 5448, TS 33.402, TS 33.501 Annex F)",
    );
    r.field("network name", String::from_utf8_lossy(&names.network_name));
    r.field(
        "identity (key derivation)",
        String::from_utf8_lossy(&names.identity),
    );
    r.field("CK'", ck_p.to_hex());
    r.field("IK'", ik_p.to_hex());
    r.field("EAP-Request/AKA'-Challenge", hex::encode(&request));
    r.field("EAP-Response/AKA'-Challenge", hex::encode(&response));
    r.field("EAP-Success", hex::encode(&eap_success));
    keys_fields(&mut r, &net_keys);
    let agree = *net_keys == *ue_keys && matches!(finish, eapp::Final::Success);
    r.field(
        "key agreement (server = peer)",
        if agree { "OK" } else { "FAILED" },
    );
    if let Some(snn) = &names.snn {
        let kausf = five::kausf_from_emsk(&net_keys.emsk);
        r.field("KAUSF (EMSK[0..256])", kausf.to_hex());
        r.field("KSEAF (A.6)", kseaf(&kausf, snn).to_hex());
    } else {
        r.field(
            "WLCP key (33.402 A.3)",
            non3gpp::wlcp_key(&net_keys.emsk).to_hex(),
        );
    }
    if explain {
        r.field(
            "PRF' key IK'|CK'",
            format!("{}{}", ik_p.to_hex(), ck_p.to_hex()),
        );
        r.field("PRF' seed S", hex::encode(&mk_input(&names.identity)));
    }
    if !agree {
        return Err("the two sides derived different keys".into());
    }
    Ok(r)
}
