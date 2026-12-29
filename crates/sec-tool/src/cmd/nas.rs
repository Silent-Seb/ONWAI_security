//! `onwai-sec nas …`: decode, verify, decipher and build security protected NAS messages (TS 24.501 / TS 24.301 with TS 33.501 / TS 33.401).

use clap::{Args, Subcommand, ValueEnum};
use sec_ciphers::{CipherAlg, Direction, IntegrityAlg, Params};
use sec_core::{Key128, hex};
use sec_nas::{
    Connection, Error, Generation, HeaderType, Keys, NasCount,
    header::{self, Parsed},
    initial::{self, Opened},
    names,
    protect::{protect, unprotect_with_count, verify_eps_service_request},
};

use super::eps::{cipher_alg, count, int_alg};
use crate::out::Report;

/// NAS security commands.
#[derive(Debug, Subcommand)]
pub enum NasCommand {
    /// Shows the security header of a NAS PDU (no key needed): header type, MAC, sequence number and, for plain 5GS messages, the message name.
    Decode(DecodeArgs),
    /// Verifies the MAC of a protected NAS PDU and deciphers it; exit code 1 if the MAC does not verify. `--search-overflow` tries
    /// the overflow counters 0..=N when only the 8-bit sequence number is known.
    Decrypt(DecryptArgs),
    /// Builds a protected NAS PDU from a plain one (5G uplink initial messages can carry a ciphered NAS message container, `--container`).
    Protect(ProtectArgs),
}

/// 4G or 5G.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Gen {
    /// EPS NAS (TS 24.301).
    #[value(name = "4g", alias = "eps")]
    G4,
    /// 5GS NAS (TS 24.501).
    #[value(name = "5g", alias = "nr")]
    G5,
}

impl From<Gen> for Generation {
    fn from(g: Gen) -> Self {
        match g {
            Gen::G4 => Self::Eps,
            Gen::G5 => Self::Nr,
        }
    }
}

/// Direction of the message.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Dir {
    /// UE to network (DIRECTION 0).
    #[value(alias = "ul", alias = "0")]
    Uplink,
    /// Network to UE (DIRECTION 1).
    #[value(alias = "dl", alias = "1")]
    Downlink,
}

impl From<Dir> for Direction {
    fn from(d: Dir) -> Self {
        match d {
            Dir::Uplink => Self::Uplink,
            Dir::Downlink => Self::Downlink,
        }
    }
}

/// `nas decode` arguments.
#[derive(Debug, Args)]
pub struct DecodeArgs {
    /// 4g or 5g.
    #[arg(long = "gen", value_enum)]
    generation: Gen,
    /// The NAS PDU, hex.
    #[arg(long)]
    pdu: String,
}

/// Keys and algorithms shared by `decrypt` and `protect`.
#[derive(Debug, Args)]
pub struct KeyArgs {
    /// 4g or 5g.
    #[arg(long = "gen", value_enum)]
    generation: Gen,
    /// KNASint, 16 octets hex.
    #[arg(long)]
    knas_int: String,
    /// KNASenc, 16 octets hex (needed for header types 2 and 4).
    #[arg(long)]
    knas_enc: Option<String>,
    /// Integrity algorithm: 0-3 or nia0..nia3 / eia0..eia3.
    #[arg(long, default_value = "2")]
    int_alg: String,
    /// Ciphering algorithm: 0-3 or nea0..nea3 / eea0..eea3.
    #[arg(long, default_value = "2")]
    enc_alg: String,
    /// Direction of the message.
    #[arg(long, value_enum)]
    dir: Dir,
    /// 5G NAS connection identifier: 1 for 3GPP access, 2 for non-3GPP access (EPS always uses BEARER 0).
    #[arg(long, default_value_t = 1)]
    connection: u8,
}

/// `nas decrypt` arguments.
#[derive(Debug, Args)]
pub struct DecryptArgs {
    #[command(flatten)]
    keys: KeyArgs,
    /// The protected NAS PDU, hex.
    #[arg(long)]
    pdu: String,
    /// The NAS overflow counter (default 0): COUNT = overflow ‖ the message's sequence number.
    #[arg(long, default_value_t = 0, conflicts_with = "search_overflow")]
    overflow: u16,
    /// Try the overflow counters 0..=N and use the first one whose MAC verifies.
    #[arg(long)]
    search_overflow: Option<u16>,
}

/// `nas protect` arguments.
#[derive(Debug, Args)]
pub struct ProtectArgs {
    #[command(flatten)]
    keys: KeyArgs,
    /// The plain NAS message, hex.
    #[arg(long)]
    plain: String,
    /// The 24-bit NAS COUNT, decimal or 0x hex.
    #[arg(long)]
    count: String,
    /// Security header type: 1 integrity, 2 integrity and ciphered, 3 integrity with new context, 4 integrity and ciphered with new context.
    /// EPS only: 5 partially ciphered (CONTROL PLANE SERVICE REQUEST), 11 EMM TRANSPORT (--plain is the data container).
    #[arg(long, default_value_t = 1)]
    header_type: u8,
    /// 5G uplink initial message (REGISTRATION REQUEST, DEREGISTRATION REQUEST, SERVICE REQUEST): put the non-cleartext IEs into a
    /// ciphered NAS message container first (TS 24.501 4.4.6); needs `--knas-enc` and header type 1.
    #[arg(long)]
    container: bool,
}

fn build_keys(a: &KeyArgs, need_enc: bool) -> Result<(Keys, Connection), String> {
    let int_key =
        Key128::from_hex(&a.knas_int, "KNASint").map_err(|e| format!("--knas-int: {e}"))?;
    let enc_key = match &a.knas_enc {
        Some(k) => Key128::from_hex(k, "KNASenc").map_err(|e| format!("--knas-enc: {e}"))?,
        None if need_enc => {
            return Err("--knas-enc is needed (the header type is ciphered, or --container ciphers the NAS message container)".into());
        }
        None => Key128::new([0; 16]),
    };
    let connection = match a.connection {
        1 => Connection::ThreeGpp,
        2 => Connection::NonThreeGpp,
        _ => return Err("--connection must be 1 or 2".into()),
    };
    let int_alg: IntegrityAlg = int_alg(&a.int_alg)?;
    let enc_alg: CipherAlg = cipher_alg(&a.enc_alg)?;
    Ok((
        Keys {
            int_key,
            enc_key,
            int_alg,
            enc_alg,
        },
        connection,
    ))
}

/// With `--explain`: the algorithm inputs and the octets the MAC covers (TS 33.501 6.4.3.1, TS 24.501 4.4.3.3).
fn explain_inputs(
    r: &mut Report,
    generation: Generation,
    connection: Connection,
    dir: Direction,
    count: NasCount,
    pdu: &[u8],
) {
    let bearer = match generation {
        Generation::Nr => connection.id(),
        Generation::Eps => 0,
    };
    r.field(
        "algorithm inputs",
        format!(
            "COUNT {:#010x} (0x00 ‖ overflow {:#06x} ‖ SQN {:#04x}), BEARER {bearer}, DIRECTION {}",
            count.value(),
            count.overflow,
            count.sqn,
            dir.bit()
        ),
    );
    if let Ok(p) = Params::new(count.value(), bearer, dir) {
        r.field(
            "COUNT ‖ BEARER ‖ DIRECTION ‖ 0^26",
            hex::encode(&p.header()),
        );
    }
    if let Ok(Parsed::Protected(v)) = header::parse(generation, pdu) {
        r.field("MAC input (SN ‖ message)", hex::encode(&v.signed()));
    }
}

/// Runs a subcommand.
pub fn run(c: &NasCommand, explain: bool) -> Result<Report, String> {
    match c {
        NasCommand::Decode(a) => {
            let b = hex::decode(&a.pdu).map_err(|e| format!("--pdu: {e}"))?;
            let g: Generation = a.generation.into();
            let mut r = Report::new("NAS PDU");
            match header::parse(g, &b).map_err(|e| e.to_string())? {
                Parsed::Plain(m) => {
                    r.field("security", "plain (not security protected)");
                    if g == Generation::Nr {
                        r.field("message", names::describe_5gs(m));
                        initial_ies(&mut r, m);
                    }
                }
                Parsed::Protected(v) => {
                    r.field("security", v.header_type.describe());
                    r.field("security header type", v.header_type.value().to_string());
                    r.field("MAC", hex::encode(&v.mac));
                    r.field("sequence number", v.sqn.to_string());
                    r.field("body", hex::encode(v.body));
                    r.field("signed octets (SN and body)", hex::encode(&v.signed()));
                }
                Parsed::EpsServiceRequest(s) => {
                    r.field("security", "EPS SERVICE REQUEST, short form");
                    r.field("KSI", s.ksi.to_string());
                    r.field("sequence number (5 bits)", s.sqn_low.to_string());
                    r.field("short MAC", hex::encode(&s.short_mac));
                }
            }
            Ok(r)
        }
        NasCommand::Decrypt(a) => {
            let b = hex::decode(&a.pdu).map_err(|e| format!("--pdu: {e}"))?;
            let g: Generation = a.keys.generation.into();
            let sqn = match header::parse(g, &b).map_err(|e| e.to_string())? {
                Parsed::Protected(v) => v.sqn,
                Parsed::Plain(_) => return Err(Error::NotProtected.to_string()),
                Parsed::EpsServiceRequest(_) => {
                    // the short form has no body: check its MAC with the 5-bit sequence number
                    let (k, _) = build_keys(&a.keys, false)?;
                    let n = verify_eps_service_request(&k, None, &b).map_err(|e| e.to_string())?;
                    let mut r = Report::new("EPS SERVICE REQUEST (short form)");
                    r.field("MAC", "ok");
                    r.field("NAS COUNT (5 LSB known)", n.value().to_string());
                    return Ok(r);
                }
            };
            let header_type = match header::parse(g, &b) {
                Ok(Parsed::Protected(v)) => v.header_type,
                _ => unreachable!("parsed above"),
            };
            let (k, connection) = build_keys(&a.keys, header_type.uses_cipher())?;
            let dir: Direction = a.keys.dir.into();
            if a.search_overflow.is_some() && k.int_alg == IntegrityAlg::Null {
                return Err("with the null integrity algorithm the MAC is not checked, so the overflow cannot be searched: give --overflow".into());
            }
            let last = a.search_overflow.unwrap_or(a.overflow);
            let first = if a.search_overflow.is_some() {
                0
            } else {
                a.overflow
            };
            let mut found = None;
            for overflow in first..=last {
                let cnt = NasCount { overflow, sqn };
                match unprotect_with_count(g, &k, connection, dir, cnt, &b) {
                    Ok(u) => {
                        found = Some(u);
                        break;
                    }
                    Err(Error::MacMismatch) => continue,
                    Err(e) => return Err(e.to_string()),
                }
            }
            let u = found.ok_or_else(|| {
                if a.search_overflow.is_some() {
                    format!("NAS MAC does not verify for overflow 0..={last} (wrong key, algorithm, direction, connection or COUNT)")
                } else {
                    Error::MacMismatch.to_string()
                }
            })?;
            let mut r = Report::new("NAS PDU, MAC verified");
            r.field("security", u.header_type.describe());
            r.field(
                "NAS COUNT",
                format!(
                    "{} (overflow {}, SQN {})",
                    u.count.value(),
                    u.count.overflow,
                    u.count.sqn
                ),
            );
            if explain {
                explain_inputs(&mut r, g, connection, dir, u.count, &b);
            }
            let what = if u.header_type == HeaderType::EmmTransport {
                "data container"
            } else {
                "plain NAS message"
            };
            r.field(what, hex::encode(&u.plain));
            if g == Generation::Nr {
                r.field("message", names::describe_5gs(&u.plain));
                if dir == Direction::Uplink && initial::Kind::of(&u.plain).is_some() {
                    match (&a.keys.knas_enc, initial::layout(&u.plain)) {
                        (_, Err(e)) => {
                            r.field("NAS message container", format!("not read: {e}"));
                        }
                        (_, Ok(l)) if l.container().is_none() => {}
                        (None, Ok(_)) => {
                            r.field(
                                "NAS message container",
                                "present; give --knas-enc to decipher it (TS 24.501 4.4.6)",
                            );
                        }
                        (Some(_), Ok(_)) => {
                            match initial::open(&k, connection, u.count, &u.plain) {
                                Ok(Opened::Message(m)) => {
                                    r.field("NAS message container, deciphered", hex::encode(&m));
                                    r.field("initial message", names::describe_5gs(&m));
                                }
                                Ok(Opened::NoContainer) => {}
                                Err(e) => {
                                    r.field("NAS message container", format!("not read: {e}"));
                                }
                            }
                        }
                    }
                }
            }
            Ok(r)
        }
        NasCommand::Protect(a) => {
            let ht = HeaderType::from_value(a.header_type)
                .filter(|t| t.defined_in(a.keys.generation.into()))
                .ok_or("--header-type must be 1..=4, or for EPS 5 or 11")?;
            let (k, connection) = build_keys(&a.keys, ht.uses_cipher() || a.container)?;
            let mut plain = hex::decode(&a.plain).map_err(|e| format!("--plain: {e}"))?;
            let cnt =
                NasCount::from_value(count(&a.count, "--count")?).map_err(|e| e.to_string())?;
            if a.container {
                if !matches!(a.keys.generation, Gen::G5)
                    || Direction::from(a.keys.dir) != Direction::Uplink
                    || ht != HeaderType::IntegrityProtected
                {
                    return Err(
                        "--container is for 5G uplink initial messages with --header-type 1".into(),
                    );
                }
                plain = initial::wrap(&k, connection, cnt, &plain).map_err(|e| e.to_string())?;
            }
            let out = protect(
                a.keys.generation.into(),
                &k,
                connection,
                a.keys.dir.into(),
                cnt,
                ht,
                &plain,
            )
            .map_err(|e| e.to_string())?;
            let mut r = Report::new("Security protected NAS PDU");
            r.field("security", ht.describe());
            r.field("NAS COUNT", cnt.value().to_string());
            if a.container {
                r.field(
                    "plain message with NAS message container",
                    hex::encode(&plain),
                );
            }
            if explain {
                explain_inputs(
                    &mut r,
                    a.keys.generation.into(),
                    connection,
                    a.keys.dir.into(),
                    cnt,
                    &out,
                );
            }
            r.field("protected NAS PDU", hex::encode(&out));
            Ok(r)
        }
    }
}

/// For a plain REGISTRATION, DEREGISTRATION or SERVICE REQUEST: which optional IEs it has and which of them 4.4.6 lists as cleartext.
fn initial_ies(r: &mut Report, plain: &[u8]) {
    if initial::Kind::of(plain).is_none() {
        return;
    }
    match initial::layout(plain) {
        Ok(l) => {
            let list: Vec<String> = l
                .ies
                .iter()
                .map(|i| {
                    let tag = if i.iei == initial::NAS_MESSAGE_CONTAINER_IEI {
                        "NAS message container"
                    } else if i.cleartext {
                        "cleartext"
                    } else {
                        "non-cleartext"
                    };
                    format!("{:#04x} ({tag}, {} octets)", i.iei, i.bytes.len())
                })
                .collect();
            r.field(
                "optional IEs (TS 24.501 4.4.6)",
                if list.is_empty() {
                    "none".to_owned()
                } else {
                    list.join(", ")
                },
            );
        }
        Err(e) => {
            r.field("optional IEs", format!("not read: {e}"));
        }
    }
}
