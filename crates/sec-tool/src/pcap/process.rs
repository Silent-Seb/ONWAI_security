//! The NAS part of `pcap nas`: key configuration, NGAP / NAS extraction and the per-UE COUNT state.

use std::collections::{HashMap, HashSet};

use onwai_ngap::{
    decode_pdu, encode_pdu,
    types::{InitiatingMessage, NgapPdu},
};
use sec_5gs::keys::Kamf;
use sec_ciphers::{CipherAlg, Direction, IntegrityAlg};
use sec_core::{Key128, hex};
use sec_nas::{
    Connection, Error as NasError, Generation, HeaderType, Keys, NasCount, acceptance,
    header::{self, Parsed},
    initial, names,
    protect::unprotect_with_count,
};
use serde::Deserialize;

use super::{
    capture::{Capture, Packet},
    net::{self, FLAG_BEGIN, FLAG_END},
};

/// PPID of NGAP (TS 38.412).
const PPID_NGAP: u32 = 60;

// ---------------------------------------------------------------- key file

#[derive(Debug, Deserialize)]
struct RawFile {
    #[serde(default)]
    context: Vec<RawContext>,
}

#[derive(Debug, Deserialize)]
struct RawContext {
    ran_ue_ngap_id: Option<u32>,
    amf_ue_ngap_id: Option<u64>,
    kamf: Option<String>,
    knas_int: Option<String>,
    knas_enc: Option<String>,
    int_alg: Option<u8>,
    enc_alg: Option<u8>,
}

#[derive(Debug, Clone)]
enum Source {
    Kamf(Kamf),
    Explicit(Keys),
}

#[derive(Debug, Clone)]
struct Context {
    ran: Option<u32>,
    amf: Option<u64>,
    source: Source,
}

/// The keys of the UEs of a capture (the `keys.toml` file).
///
/// ```toml
/// [[context]]                  # one table per security context; selectors are optional, a table without any applies to every UE
/// ran_ue_ngap_id = 1           # and/or amf_ue_ngap_id = 5
/// kamf = "…64 hex digits…"     # the NAS keys are derived with the algorithms of the SECURITY MODE COMMAND
///
/// [[context]]
/// ran_ue_ngap_id = 2
/// knas_int = "…32 hex digits…" # explicit keys instead of kamf
/// knas_enc = "…32 hex digits…"
/// int_alg = 2                  # default 2 (NIA2); enc_alg likewise
/// enc_alg = 2
/// ```
#[derive(Debug, Clone, Default)]
pub struct KeyConfig {
    contexts: Vec<Context>,
}

impl KeyConfig {
    /// Parses the TOML text.
    pub fn parse(text: &str) -> Result<Self, String> {
        let raw: RawFile = toml::from_str(text).map_err(|e| format!("key file: {e}"))?;
        let mut contexts = Vec::new();
        for (i, c) in raw.context.iter().enumerate() {
            let at = |m: &str| format!("key file, context {}: {m}", i + 1);
            let source = match (&c.kamf, &c.knas_int) {
                (Some(k), None) => {
                    if c.knas_enc.is_some() {
                        return Err(at("knas_enc without knas_int"));
                    }
                    Source::Kamf(Kamf::from_hex(k).map_err(|e| at(&format!("kamf: {e}")))?)
                }
                (None, Some(ki)) => {
                    let int_key =
                        Key128::from_hex(ki, "knas_int").map_err(|e| at(&e.to_string()))?;
                    let enc_key = match &c.knas_enc {
                        Some(k) => {
                            Key128::from_hex(k, "knas_enc").map_err(|e| at(&e.to_string()))?
                        }
                        None => Key128::new([0; 16]),
                    };
                    Source::Explicit(Keys {
                        int_key,
                        enc_key,
                        int_alg: IntegrityAlg::from_number(c.int_alg.unwrap_or(2))
                            .map_err(|e| at(&e.to_string()))?,
                        enc_alg: CipherAlg::from_number(c.enc_alg.unwrap_or(2))
                            .map_err(|e| at(&e.to_string()))?,
                    })
                }
                (Some(_), Some(_)) => return Err(at("give either kamf or knas_int, not both")),
                (None, None) => return Err(at("give kamf or knas_int")),
            };
            contexts.push(Context {
                ran: c.ran_ue_ngap_id,
                amf: c.amf_ue_ngap_id,
                source,
            });
        }
        Ok(Self { contexts })
    }

    fn select(&self, ran: Option<u32>, amf: Option<u64>) -> Option<&Context> {
        self.contexts
            .iter()
            .find(|c| c.ran.is_none_or(|r| Some(r) == ran) && c.amf.is_none_or(|a| Some(a) == amf))
    }
}

// ---------------------------------------------------------------- findings

/// What happened to one NAS-PDU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// A plain NAS message (security header type 0): nothing to do.
    Plain,
    /// The MAC verified and the message was deciphered (or was integrity protected only).
    Verified {
        /// The security header type of the message.
        header_type: HeaderType,
        /// The NAS COUNT it was protected with.
        count: NasCount,
        /// The message was written into the output (false for fragmented SCTP messages and when no output was requested).
        patched: bool,
        /// The message is an initial NAS message whose NAS message container was deciphered: the plain message of the finding is the
        /// message from the container (TS 24.501 4.4.6), not the cleartext message that carried it.
        container: bool,
    },
    /// A plain NAS message after the secure exchange of NAS messages was established for this UE (the SECURITY MODE COMPLETE was seen
    /// and verified): the receiver discards it (TS 24.501 4.4.4.2, 4.4.4.3). Only reported when keys were given for the UE.
    PlainAfterSecurity,
    /// The MAC does not verify with the keys of the file.
    MacFailed,
    /// No key context of the file applies to this UE.
    NoKeys,
    /// No SECURITY MODE COMMAND was seen yet, so the algorithms (and with `kamf` the keys) are unknown.
    NoContextYet,
    /// The NAS message or the SECURITY MODE COMMAND is malformed.
    Malformed(String),
}

/// One NAS-PDU found in the capture.
#[derive(Debug, Clone)]
pub struct Finding {
    /// Frame number.
    pub frame: usize,
    /// "uplink" or "downlink".
    pub direction: &'static str,
    /// The NGAP message name.
    pub message: &'static str,
    /// Which IE of the message ("NAS-PDU", "PDU session NAS-PDU of session list").
    pub slot: &'static str,
    /// RAN-UE-NGAP-ID, if the message carries one.
    pub ran_ue_ngap_id: Option<u32>,
    /// AMF-UE-NGAP-ID, if the message carries one.
    pub amf_ue_ngap_id: Option<u64>,
    /// What was done.
    pub outcome: Outcome,
    /// The plain NAS message when it could be recovered (hex of its first octets is shown by the tool).
    pub plain: Option<Vec<u8>>,
}

/// Totals over a capture.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Counts {
    /// Packets in the file.
    pub packets: usize,
    /// SCTP packets with at least one NGAP DATA chunk.
    pub ngap_packets: usize,
    /// NGAP messages decoded.
    pub ngap_messages: usize,
    /// NGAP messages that did not decode.
    pub ngap_errors: usize,
    /// NAS-PDUs found.
    pub nas_pdus: usize,
    /// NAS-PDUs whose MAC verified.
    pub verified: usize,
    /// NAS-PDUs whose MAC failed.
    pub mac_failed: usize,
    /// Plain NAS messages seen after the secure exchange was established ([`Outcome::PlainAfterSecurity`]).
    pub plain_after_security: usize,
    /// Packets rewritten.
    pub patched_packets: usize,
    /// DATA chunks skipped as retransmissions.
    pub retransmissions: usize,
    /// NGAP messages seen in fragments (verified but not patched).
    pub fragmented: usize,
}

// ---------------------------------------------------------------- NAS slots of an NGAP message

struct Slot<'a> {
    label: &'static str,
    direction: Direction,
    pdu: &'a mut Vec<u8>,
}

struct Slots<'a> {
    message: &'static str,
    ran: Option<u32>,
    amf: Option<u64>,
    slots: Vec<Slot<'a>>,
}

fn slots(pdu: &mut NgapPdu) -> Option<Slots<'_>> {
    use Direction::{Downlink as D, Uplink as U};
    let NgapPdu::InitiatingMessage(m) = pdu else {
        return None;
    };
    let one = |label, direction, pdu| Slot {
        label,
        direction,
        pdu,
    };
    Some(match m {
        InitiatingMessage::InitialUeMessage(x) => Slots {
            message: "InitialUEMessage",
            ran: Some(x.ran_ue_ngap_id.0),
            amf: None,
            slots: vec![one("NAS-PDU", U, &mut x.nas_pdu.0)],
        },
        InitiatingMessage::UplinkNasTransport(x) => Slots {
            message: "UplinkNASTransport",
            ran: Some(x.ran_ue_ngap_id.0),
            amf: Some(x.amf_ue_ngap_id.0),
            slots: vec![one("NAS-PDU", U, &mut x.nas_pdu.0)],
        },
        InitiatingMessage::NasNonDeliveryIndication(x) => Slots {
            message: "NASNonDeliveryIndication",
            ran: Some(x.ran_ue_ngap_id.0),
            amf: Some(x.amf_ue_ngap_id.0),
            slots: x
                .nas_pdu
                .iter_mut()
                .map(|n| one("NAS-PDU", U, &mut n.0))
                .collect(),
        },
        InitiatingMessage::DownlinkNasTransport(x) => Slots {
            message: "DownlinkNASTransport",
            ran: Some(x.ran_ue_ngap_id.0),
            amf: Some(x.amf_ue_ngap_id.0),
            slots: vec![one("NAS-PDU", D, &mut x.nas_pdu.0)],
        },
        InitiatingMessage::InitialContextSetupRequest(x) => {
            let mut v = Vec::new();
            if let Some(n) = &mut x.nas_pdu {
                v.push(one("NAS-PDU", D, &mut n.0));
            }
            if let Some(list) = &mut x.pdu_session_resource_setup_list_cxt_req {
                for item in &mut list.0 {
                    if let Some(n) = &mut item.nas_pdu {
                        v.push(one("NAS-PDU of a PDU session", D, &mut n.0));
                    }
                }
            }
            Slots {
                message: "InitialContextSetupRequest",
                ran: Some(x.ran_ue_ngap_id.0),
                amf: Some(x.amf_ue_ngap_id.0),
                slots: v,
            }
        }
        InitiatingMessage::PduSessionResourceSetupRequest(x) => {
            let mut v = Vec::new();
            if let Some(n) = &mut x.nas_pdu {
                v.push(one("NAS-PDU", D, &mut n.0));
            }
            for item in &mut x.pdu_session_resource_setup_list_su_req.0 {
                if let Some(n) = &mut item.pdu_session_nas_pdu {
                    v.push(one("NAS-PDU of a PDU session", D, &mut n.0));
                }
            }
            Slots {
                message: "PDUSessionResourceSetupRequest",
                ran: Some(x.ran_ue_ngap_id.0),
                amf: Some(x.amf_ue_ngap_id.0),
                slots: v,
            }
        }
        InitiatingMessage::PduSessionResourceModifyRequest(x) => {
            let mut v = Vec::new();
            for item in &mut x.pdu_session_resource_modify_list_mod_req.0 {
                if let Some(n) = &mut item.nas_pdu {
                    v.push(one("NAS-PDU of a PDU session", D, &mut n.0));
                }
            }
            Slots {
                message: "PDUSessionResourceModifyRequest",
                ran: Some(x.ran_ue_ngap_id.0),
                amf: Some(x.amf_ue_ngap_id.0),
                slots: v,
            }
        }
        InitiatingMessage::PduSessionResourceReleaseCommand(x) => {
            let mut v = Vec::new();
            if let Some(n) = &mut x.nas_pdu {
                v.push(one("NAS-PDU", D, &mut n.0));
            }
            Slots {
                message: "PDUSessionResourceReleaseCommand",
                ran: Some(x.ran_ue_ngap_id.0),
                amf: Some(x.amf_ue_ngap_id.0),
                slots: v,
            }
        }
        _ => return None,
    })
}

// ---------------------------------------------------------------- per-UE state

#[derive(Debug, Default)]
struct UeState {
    /// The SECURITY MODE COMPLETE verified: the secure exchange of NAS messages is established.
    secure: bool,
    keys: Option<Keys>,
    ul_last: Option<NasCount>,
    dl_last: Option<NasCount>,
}

/// (source address, source port, destination address, destination port) of one direction of an SCTP association.
type AssocKey = (Vec<u8>, u16, Vec<u8>, u16);

/// The association of both directions: the endpoints in a fixed order, so that the uplink and downlink messages of a UE share one state.
fn association(k: &AssocKey) -> AssocKey {
    if (&k.0, k.1) <= (&k.2, k.3) {
        k.clone()
    } else {
        (k.2.clone(), k.3, k.0.clone(), k.1)
    }
}

#[derive(Default)]
struct Engine {
    counts: Counts,
    findings: Vec<Finding>,
    ues: HashMap<(AssocKey, u32), UeState>,
    seen_tsn: HashSet<(AssocKey, u32)>,
    pending: HashMap<AssocKey, Pending>,
}

struct Pending {
    data: Vec<u8>,
    next_tsn: u32,
}

fn verdict_for_keys(
    ctx: &Context,
    state: &mut UeState,
    header_type: HeaderType,
    body: &[u8],
) -> Result<(), Outcome> {
    match &ctx.source {
        Source::Explicit(k) => {
            if state.keys.is_none() {
                state.keys = Some(k.clone());
            }
            Ok(())
        }
        Source::Kamf(kamf) => {
            if header_type == HeaderType::IntegrityProtectedNewContext {
                // SECURITY MODE COMMAND: EPD 7E, security header type 0, message type 5D, selected NAS security algorithms
                if body.len() < 4 || body[0] != 0x7E || body[2] != 0x5D {
                    return Err(Outcome::Malformed(
                        "security header type 3 but the message is not a SECURITY MODE COMMAND"
                            .into(),
                    ));
                }
                let enc = CipherAlg::from_number(body[3] >> 4)
                    .map_err(|e| Outcome::Malformed(e.to_string()))?;
                let int = IntegrityAlg::from_number(body[3] & 15)
                    .map_err(|e| Outcome::Malformed(e.to_string()))?;
                let k = kamf.nas_keys(enc, int);
                state.keys = Some(Keys {
                    int_key: k.int.secret().clone(),
                    enc_key: k.enc.secret().clone(),
                    int_alg: int,
                    enc_alg: enc,
                });
            }
            if state.keys.is_none() {
                return Err(Outcome::NoContextYet);
            }
            Ok(())
        }
    }
}

impl Engine {
    /// Verifies and deciphers one NAS-PDU. Returns the outcome and the plain message if recovered.
    fn nas(
        &mut self,
        ue: (AssocKey, u32),
        ctx: Option<&Context>,
        dir: Direction,
        bytes: &[u8],
    ) -> (Outcome, Option<Vec<u8>>) {
        let parsed = match header::parse(Generation::Nr, bytes) {
            Ok(p) => p,
            Err(e) => return (Outcome::Malformed(e.to_string()), None),
        };
        let view = match parsed {
            Parsed::Plain(m) => {
                let secure = self.ues.get(&ue).is_some_and(|s| s.secure);
                // the receiver of an uplink message is the AMF, of a downlink message the UE (4.4.4.3, 4.4.4.2)
                let accepted = if dir == Direction::Uplink {
                    acceptance::amf_may_process_unprotected(m, secure, true)
                } else {
                    acceptance::ue_may_process_unprotected(m, secure, false)
                };
                let outcome = if secure && !accepted {
                    Outcome::PlainAfterSecurity
                } else {
                    Outcome::Plain
                };
                return (outcome, Some(m.to_vec()));
            }
            Parsed::Protected(v) => v,
            Parsed::EpsServiceRequest(_) => {
                return (
                    Outcome::Malformed("EPS message in a 5GS capture".into()),
                    None,
                );
            }
        };
        let Some(ctx) = ctx else {
            return (Outcome::NoKeys, None);
        };
        let state = self.ues.entry(ue).or_default();
        if view.header_type == HeaderType::IntegrityProtectedNewContext {
            // a new security context: both NAS COUNTs restart at zero
            state.ul_last = None;
            state.dl_last = None;
            state.keys = None;
            state.secure = false;
        }
        if let Err(o) = verdict_for_keys(ctx, state, view.header_type, view.body) {
            return (o, None);
        }
        let keys = state.keys.clone().expect("keys were just set");
        let last = if dir == Direction::Uplink {
            state.ul_last
        } else {
            state.dl_last
        };
        let mut candidates = Vec::new();
        if let Ok(c) = NasCount::estimate(last, view.sqn) {
            candidates.push(c);
        }
        if let Some(l) = last {
            let repeat = NasCount {
                overflow: l.overflow,
                sqn: view.sqn,
            };
            if !candidates.contains(&repeat) {
                candidates.push(repeat); // a NAS retransmission: the COUNT is not above the largest accepted one
            }
        }
        for count in candidates {
            match unprotect_with_count(
                Generation::Nr,
                &keys,
                Connection::ThreeGpp,
                dir,
                count,
                bytes,
            ) {
                Ok(u) => {
                    let slot = if dir == Direction::Uplink {
                        &mut state.ul_last
                    } else {
                        &mut state.dl_last
                    };
                    if slot.is_none_or(|l| count > l) {
                        *slot = Some(count);
                    }
                    if u.header_type == HeaderType::IntegrityProtectedAndCipheredNewContext {
                        state.secure = true;
                    }
                    let mut plain = u.plain;
                    let mut container = false;
                    if dir == Direction::Uplink
                        && initial::Kind::of(&plain).is_some()
                        && let Ok(initial::Opened::Message(inner)) =
                            initial::open(&keys, Connection::ThreeGpp, count, &plain)
                    {
                        plain = inner;
                        container = true;
                    }
                    return (
                        Outcome::Verified {
                            header_type: u.header_type,
                            count,
                            patched: false,
                            container,
                        },
                        Some(plain),
                    );
                }
                Err(NasError::MacMismatch) => continue,
                Err(e) => return (Outcome::Malformed(e.to_string()), None),
            }
        }
        (Outcome::MacFailed, None)
    }

    /// Handles one complete NGAP message. Returns the re-encoded bytes if some NAS-PDU was replaced and `patch` is set.
    fn ngap(
        &mut self,
        assoc: &AssocKey,
        frame: usize,
        bytes: &[u8],
        keys: &KeyConfig,
        patch: bool,
    ) -> Option<Vec<u8>> {
        let decoded = match decode_pdu(bytes) {
            Ok(d) => d,
            Err(_) => {
                self.counts.ngap_errors += 1;
                return None;
            }
        };
        self.counts.ngap_messages += 1;
        let mut pdu = decoded.pdu;
        let found = slots(&mut pdu)?;
        let (message, ran, amf) = (found.message, found.ran, found.amf);
        let ctx = keys.select(ran, amf).cloned();
        let mut changed = false;
        let mut replacements: Vec<(usize, Vec<u8>)> = Vec::new();
        let mut list = Vec::new();
        for (i, s) in found.slots.iter().enumerate() {
            self.counts.nas_pdus += 1;
            let ue = (association(assoc), ran.unwrap_or(0));
            let (mut outcome, plain) = self.nas(ue, ctx.as_ref(), s.direction, s.pdu);
            match &outcome {
                Outcome::Verified { .. } => self.counts.verified += 1,
                Outcome::MacFailed => self.counts.mac_failed += 1,
                Outcome::PlainAfterSecurity => self.counts.plain_after_security += 1,
                _ => {}
            }
            if let (Outcome::Verified { patched, .. }, Some(p), true) =
                (&mut outcome, &plain, patch)
            {
                replacements.push((i, p.clone()));
                *patched = true;
                changed = true;
            }
            list.push(Finding {
                frame,
                direction: if s.direction == Direction::Uplink {
                    "uplink"
                } else {
                    "downlink"
                },
                message,
                slot: s.label,
                ran_ue_ngap_id: ran,
                amf_ue_ngap_id: amf,
                outcome,
                plain,
            });
        }
        self.findings.extend(list);
        if !changed {
            return None;
        }
        // apply the replacements to the slots of the (mutable) PDU
        let mut found = slots(&mut pdu).expect("the same message has the same slots");
        for (i, p) in replacements {
            *found.slots[i].pdu = p;
        }
        encode_pdu(&pdu).ok()
    }
}

/// Runs the analysis over a capture. With `patch` the NAS-PDUs that verified are replaced by their plain messages in the packets of `capture`
/// (the caller then writes the capture to a new file); without it the capture is only read.
pub fn analyse(capture: &mut Capture, keys: &KeyConfig, patch: bool) -> (Counts, Vec<Finding>) {
    let mut engine = Engine::default();
    for pkt in capture.packets_mut() {
        engine.counts.packets += 1;
        engine.packet(pkt, keys, patch);
    }
    (engine.counts, engine.findings)
}

impl Engine {
    fn packet(&mut self, pkt: &mut Packet, keys: &KeyConfig, patch: bool) {
        if !pkt.complete() {
            return;
        }
        let Some(loc) = net::locate_sctp(pkt.link_type, &pkt.data) else {
            return;
        };
        let Some((head, mut chunks)) = net::parse_chunks(&loc.sctp) else {
            return;
        };
        let assoc: AssocKey = (
            loc.src.clone(),
            u16::from_be_bytes([head[0], head[1]]),
            loc.dst.clone(),
            u16::from_be_bytes([head[2], head[3]]),
        );
        let mut any_ngap = false;
        let mut modified = false;
        for ch in &mut chunks {
            let Some(d) = ch.as_data() else { continue };
            if d.ppid != PPID_NGAP {
                continue;
            }
            any_ngap = true;
            if !self.seen_tsn.insert((assoc.clone(), d.tsn)) {
                self.counts.retransmissions += 1;
                continue;
            }
            let (begin, end) = (ch.flags & FLAG_BEGIN != 0, ch.flags & FLAG_END != 0);
            let (tsn, data) = (d.tsn, d.data.to_vec());
            if begin && end {
                if let Some(new) = self.ngap(&assoc, pkt.number, &data, keys, patch) {
                    ch.set_data(&new);
                    modified = true;
                }
            } else if begin {
                self.pending.insert(
                    assoc.clone(),
                    Pending {
                        data,
                        next_tsn: tsn.wrapping_add(1),
                    },
                );
            } else if let Some(p) = self.pending.get_mut(&assoc) {
                if p.next_tsn == tsn {
                    p.data.extend_from_slice(&data);
                    p.next_tsn = tsn.wrapping_add(1);
                    if end {
                        let whole = self.pending.remove(&assoc).expect("present").data;
                        self.counts.fragmented += 1;
                        // verified and reported, never patched: re-fragmenting would change the TSNs
                        self.ngap(&assoc, pkt.number, &whole, keys, false);
                    }
                } else {
                    self.pending.remove(&assoc);
                }
            }
        }
        if any_ngap {
            self.counts.ngap_packets += 1;
        }
        if modified {
            let sctp = net::build_chunks(&head, &chunks);
            pkt.replace(net::rebuild(&pkt.data, &loc, &sctp));
            self.counts.patched_packets += 1;
        }
    }
}

/// A short description of a plain NAS message for the report.
pub fn describe(plain: &[u8]) -> String {
    let n = names::describe_5gs(plain);
    format!(
        "{n} ({} octets: {})",
        plain.len(),
        hex::encode(&plain[..plain.len().min(12)])
    )
}
