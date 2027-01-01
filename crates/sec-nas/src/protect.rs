//! Protecting and unprotecting NAS messages, and the stateful endpoint.
//!
//! Sender ([`protect`]): the plain message is ciphered first (header types 2 and 4: key stream as long as the plain message, KNASenc),
//! then the MAC is computed over `SN ‖ (ciphered) message` (KNASint), COUNT = `0x00 ‖ NAS COUNT`, BEARER = connection identifier (5GS) or
//! 0 (EPS), DIRECTION = 0 for uplink and 1 for downlink.
//!
//! Receiver ([`unprotect`]): the NAS COUNT is estimated from the SN so that it is higher than the largest accepted one, the MAC is
//! checked (null integrity algorithm: not checked), then the body is deciphered. The caller stores the returned COUNT as the new
//! largest accepted one (the [`Endpoint`] does that itself).

use core::ops::Range;
use sec_ciphers::{CipherAlg, Direction, IntegrityAlg, Params, cipher, mac, verify_mac};
use sec_core::Key128;
use subtle::ConstantTimeEq;

use crate::{
    Error,
    count::NasCount,
    header::{self, EPS_SERVICE_REQUEST_TYPE, Generation, HeaderType, PD_EMM, Parsed},
};

/// The NAS connection identifier of 5GS (TS 33.501 6.4.2.2); it is the BEARER input. EPS has one NAS connection and BEARER 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Connection {
    /// 3GPP access, identifier 1.
    ThreeGpp,
    /// Non-3GPP access, identifier 2.
    NonThreeGpp,
}

impl Connection {
    /// The identifier.
    pub fn id(self) -> u8 {
        match self {
            Self::ThreeGpp => 1,
            Self::NonThreeGpp => 2,
        }
    }
}

/// The NAS keys and selected algorithms of a security context.
#[derive(Debug, Clone)]
pub struct Keys {
    /// KNASint.
    pub int_key: Key128,
    /// KNASenc.
    pub enc_key: Key128,
    /// The integrity algorithm (NIA / EIA).
    pub int_alg: IntegrityAlg,
    /// The ciphering algorithm (NEA / EEA).
    pub enc_alg: CipherAlg,
}

fn bearer(generation: Generation, connection: Connection) -> u8 {
    match generation {
        Generation::Nr => connection.id(),
        Generation::Eps => 0,
    }
}

fn params(
    generation: Generation,
    connection: Connection,
    dir: Direction,
    count: NasCount,
) -> Result<Params, Error> {
    Ok(Params::new(
        count.value(),
        bearer(generation, connection),
        dir,
    )?)
}

/// Ciphers or deciphers `data` (the same operation) with the NAS ciphering algorithm. Also what protects the value part of the NAS message
/// container of an initial NAS message (TS 24.501 4.4.6): key stream as long as the data, the COUNT of the message that carries it.
pub fn cipher_container(
    generation: Generation,
    keys: &Keys,
    connection: Connection,
    dir: Direction,
    count: NasCount,
    data: &mut [u8],
) -> Result<(), Error> {
    let p = params(generation, connection, dir, count)?;
    Ok(cipher(
        keys.enc_alg,
        &keys.enc_key,
        &p,
        data,
        data.len() * 8,
    )?)
}

/// The octets of the body that are ciphered under this header type: all, none, or for header type 5 the value of the ESM message
/// container or NAS message container of the CONTROL PLANE SERVICE REQUEST, with a key stream of that length (TS 24.301 4.4.3.4, 4.4.5).
fn ciphered_part(header_type: HeaderType, body: &[u8]) -> Result<Option<Range<usize>>, Error> {
    if header_type == HeaderType::IntegrityProtectedAndPartiallyCiphered {
        control_plane_container(body)
    } else {
        Ok(header_type.ciphered().then_some(0..body.len()))
    }
}

/// Finds the container value in a plain CONTROL PLANE SERVICE REQUEST (TS 24.301 Table 8.2.33.1); `None` if it has neither container.
/// Element formats of unknown IEIs follow TS 24.007 11.2.4 for EPS: bit 8 set is one octet, `0x78` to `0x7F` have a two-octet length,
/// else a one-octet length (in 5GS the two-octet range is `0x70` to `0x7F`).
fn control_plane_container(m: &[u8]) -> Result<Option<Range<usize>>, Error> {
    const TRUNCATED: Error = Error::Malformed("truncated CONTROL PLANE SERVICE REQUEST");
    let [first, message_type, _, ..] = *m else {
        return Err(TRUNCATED);
    };
    if first != PD_EMM || message_type != CONTROL_PLANE_SERVICE_REQUEST {
        return Err(Error::Malformed(
            "header type 5 carries only a CONTROL PLANE SERVICE REQUEST",
        ));
    }
    let mut found = None;
    let mut at = 3;
    while let Some(&iei) = m.get(at) {
        at += 1;
        if iei & 0x80 != 0 {
            continue;
        }
        let length = if iei & 0x78 == 0x78 {
            let l = m.get(at..at + 2).ok_or(TRUNCATED)?;
            at += 2;
            usize::from(u16::from_be_bytes([l[0], l[1]]))
        } else {
            let l = *m.get(at).ok_or(TRUNCATED)?;
            at += 1;
            usize::from(l)
        };
        let value = at..at + length;
        if value.end > m.len() {
            return Err(TRUNCATED);
        }
        at = value.end;
        if (iei == ESM_MESSAGE_CONTAINER || iei == NAS_MESSAGE_CONTAINER)
            && found.replace(value).is_some()
        {
            return Err(Error::Malformed(
                "a CONTROL PLANE SERVICE REQUEST has at most one message container",
            ));
        }
    }
    Ok(found)
}

/// Builds a security protected message from a plain one with the given COUNT.
///
/// What `plain` is depends on the header type: for [`HeaderType::EmmTransport`] it is the data container (the octets after the
/// sequence number), for every other type a plain NAS message.
pub fn protect(
    generation: Generation,
    keys: &Keys,
    connection: Connection,
    dir: Direction,
    count: NasCount,
    header_type: HeaderType,
    plain: &[u8],
) -> Result<Vec<u8>, Error> {
    if !header_type.defined_in(generation) {
        return Err(Error::InvalidParameter(
            "the security header type does not exist in this generation",
        ));
    }
    let mut body = plain.to_vec();
    let part = ciphered_part(header_type, &body)?;
    if let Some(part) = part {
        cipher_container(generation, keys, connection, dir, count, &mut body[part])?;
    }
    let mut signed = Vec::with_capacity(1 + body.len());
    signed.push(count.sqn);
    signed.extend_from_slice(&body);
    let p = params(generation, connection, dir, count)?;
    let m = mac(keys.int_alg, &keys.int_key, &p, &signed, signed.len() * 8)?;
    Ok(header::build(generation, header_type, m, count.sqn, &body))
}

/// The result of [`unprotect`]. For [`HeaderType::EmmTransport`] `plain` is the data container, not a NAS message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unprotected {
    /// The plain NAS message.
    pub plain: Vec<u8>,
    /// The security header type.
    pub header_type: HeaderType,
    /// The estimated NAS COUNT the message was protected with; the new largest accepted COUNT.
    pub count: NasCount,
}

/// Verifies and deciphers a security protected message. `last_accepted` is the largest COUNT accepted so far in this direction (`None`
/// for a new context). Returns [`Error::NotProtected`] for a plain message; whether that is acceptable is the caller's rule (TS 24.501
/// 4.4.4.2, 4.4.4.3).
pub fn unprotect(
    generation: Generation,
    keys: &Keys,
    connection: Connection,
    dir: Direction,
    last_accepted: Option<NasCount>,
    bytes: &[u8],
) -> Result<Unprotected, Error> {
    let view = match header::parse(generation, bytes)? {
        Parsed::Protected(v) => v,
        Parsed::Plain(_) => return Err(Error::NotProtected),
        Parsed::EpsServiceRequest(_) => {
            return Err(Error::Malformed(
                "an EPS SERVICE REQUEST in its short form needs verify_eps_service_request",
            ));
        }
    };
    let count = NasCount::estimate(last_accepted, view.sqn)?;
    unprotect_with_count(generation, keys, connection, dir, count, bytes)
}

/// Like [`unprotect`] with the NAS COUNT given instead of estimated: for tools that know the overflow counter (or search for it). The
/// SN in the message must be the SQN of `count`.
pub fn unprotect_with_count(
    generation: Generation,
    keys: &Keys,
    connection: Connection,
    dir: Direction,
    count: NasCount,
    bytes: &[u8],
) -> Result<Unprotected, Error> {
    let view = match header::parse(generation, bytes)? {
        Parsed::Protected(v) => v,
        Parsed::Plain(_) => return Err(Error::NotProtected),
        Parsed::EpsServiceRequest(_) => {
            return Err(Error::Malformed(
                "an EPS SERVICE REQUEST in its short form needs verify_eps_service_request",
            ));
        }
    };
    if view.sqn != count.sqn {
        return Err(Error::InvalidParameter(
            "the COUNT's sequence number differs from the message's",
        ));
    }
    let p = params(generation, connection, dir, count)?;
    let signed = view.signed();
    if !verify_mac(
        keys.int_alg,
        &keys.int_key,
        &p,
        &signed,
        signed.len() * 8,
        &view.mac,
    )? {
        return Err(Error::MacMismatch);
    }
    let mut plain = view.body.to_vec();
    if let Some(part) = ciphered_part(view.header_type, &plain)? {
        let part = &mut plain[part];
        let bits = part.len() * 8;
        cipher(keys.enc_alg, &keys.enc_key, &p, part, bits)?;
    }
    Ok(Unprotected {
        plain,
        header_type: view.header_type,
        count,
    })
}

/// The EPS SERVICE REQUEST in its short form (TS 24.301 8.2.25, 9.9.3.19, 9.9.3.28): `0xC7 ‖ KSI (3 bits) + SN (5 bits) ‖ short MAC`.
/// The short MAC is the 16 least significant bits of the 32-bit NAS-MAC (TS 33.401 8.1.2) computed over the first two octets.
pub fn eps_service_request(keys: &Keys, ksi: u8, count: NasCount) -> Result<[u8; 4], Error> {
    if ksi > 7 {
        return Err(Error::InvalidParameter("the KSI has 3 bits"));
    }
    let first = [
        EPS_SERVICE_REQUEST_TYPE << 4 | PD_EMM,
        ksi << 5 | (count.sqn & 0x1F),
    ];
    let p = params(
        Generation::Eps,
        Connection::ThreeGpp,
        Direction::Uplink,
        count,
    )?;
    let m = mac(keys.int_alg, &keys.int_key, &p, &first, 16)?;
    Ok([first[0], first[1], m[2], m[3]])
}

/// Verifies a short-form EPS SERVICE REQUEST; returns the estimated COUNT (the 5 LSB of the SN estimate the rest).
pub fn verify_eps_service_request(
    keys: &Keys,
    last_accepted: Option<NasCount>,
    bytes: &[u8],
) -> Result<NasCount, Error> {
    let Parsed::EpsServiceRequest(s) = header::parse(Generation::Eps, bytes)? else {
        return Err(Error::Malformed("not an EPS SERVICE REQUEST"));
    };
    let count = NasCount::estimate_short(last_accepted, s.sqn_low, 5)?;
    let first = [bytes[0], bytes[1]];
    let p = params(
        Generation::Eps,
        Connection::ThreeGpp,
        Direction::Uplink,
        count,
    )?;
    // the null algorithm yields 0000 and is not checked, like any NAS MAC
    if keys.int_alg == IntegrityAlg::Null {
        return Ok(count);
    }
    let m = mac(keys.int_alg, &keys.int_key, &p, &first, 16)?;
    if !bool::from(m[2..].ct_eq(&s.short_mac)) {
        return Err(Error::MacMismatch);
    }
    Ok(count)
}

const CONTROL_PLANE_SERVICE_REQUEST: u8 = 0x4D;
const ESM_MESSAGE_CONTAINER: u8 = 0x78;
const NAS_MESSAGE_CONTAINER: u8 = 0x67;

/// Which side of the NAS connection an [`Endpoint`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The UE: sends uplink, receives downlink.
    Ue,
    /// The AMF or MME: sends downlink, receives uplink.
    Network,
}

/// One end of a NAS connection with its security context: the COUNT to use for the next message sent and the largest COUNT accepted so
/// far (TS 24.501 4.4.3.1). The keys and algorithms are those of the active context.
#[derive(Debug, Clone)]
pub struct Endpoint {
    generation: Generation,
    role: Role,
    connection: Connection,
    keys: Keys,
    tx: NasCount,
    rx: Option<NasCount>,
}

impl Endpoint {
    /// A fresh context: both COUNTs start at zero.
    pub fn new(generation: Generation, role: Role, connection: Connection, keys: Keys) -> Self {
        Self {
            generation,
            role,
            connection,
            keys,
            tx: NasCount::default(),
            rx: None,
        }
    }

    /// Continues a stored context (for example one read back from the USIM): `tx` is the COUNT of the next message to send, `rx` the
    /// largest COUNT accepted so far.
    pub fn resume(
        generation: Generation,
        role: Role,
        connection: Connection,
        keys: Keys,
        tx: NasCount,
        rx: Option<NasCount>,
    ) -> Self {
        Self {
            generation,
            role,
            connection,
            keys,
            tx,
            rx,
        }
    }

    fn send_dir(&self) -> Direction {
        match self.role {
            Role::Ue => Direction::Uplink,
            Role::Network => Direction::Downlink,
        }
    }

    fn recv_dir(&self) -> Direction {
        match self.role {
            Role::Ue => Direction::Downlink,
            Role::Network => Direction::Uplink,
        }
    }

    /// The COUNT the next message sent will carry.
    pub fn next_tx_count(&self) -> NasCount {
        self.tx
    }

    /// The largest COUNT accepted so far.
    pub fn last_rx_count(&self) -> Option<NasCount> {
        self.rx
    }

    /// Replaces the keys and restarts both COUNTs (a new KAMF or KASME was taken into use).
    pub fn new_context(&mut self, keys: Keys) {
        self.keys = keys;
        self.tx = NasCount::default();
        self.rx = None;
    }

    /// Protects `plain` and advances the sending COUNT. At the end of the COUNT range the call fails with [`Error::CountWrap`] (the node
    /// must get a new key or release the connection), except with the null integrity algorithm, which lets the COUNT wrap (4.4.3.5).
    pub fn send(&mut self, header_type: HeaderType, plain: &[u8]) -> Result<Vec<u8>, Error> {
        let next = if self.keys.int_alg == IntegrityAlg::Null {
            self.tx.next_wrapping()
        } else {
            self.tx.next()?
        };
        let out = protect(
            self.generation,
            &self.keys,
            self.connection,
            self.send_dir(),
            self.tx,
            header_type,
            plain,
        )?;
        self.tx = next;
        Ok(out)
    }

    /// UE side, 5GS: sends an initial NAS message (REGISTRATION REQUEST, DEREGISTRATION REQUEST or SERVICE REQUEST) of a valid context,
    /// integrity protected (header type 1) and with the non-cleartext IEs in a ciphered NAS message container (TS 24.501 4.4.6, see
    /// [`crate::initial`]). `full` is the complete plain message.
    ///
    /// # Errors
    /// [`Error::InvalidParameter`] for an EPS or network-side endpoint, the errors of [`crate::initial::wrap`] and of [`Self::send`].
    pub fn send_initial(&mut self, full: &[u8]) -> Result<Vec<u8>, Error> {
        if self.generation != Generation::Nr || self.role != Role::Ue {
            return Err(Error::InvalidParameter(
                "initial messages are sent by a 5GS UE",
            ));
        }
        let plain = crate::initial::wrap(&self.keys, self.connection, self.tx, full)?;
        self.send(HeaderType::IntegrityProtected, &plain)
    }

    /// Network side, 5GS: like [`Self::receive`], and if the message is an initial one with a NAS message container the contents are
    /// deciphered with the COUNT of the outer message and returned as `plain` (the message that triggered the procedure, 4.4.6). A
    /// failure leaves the state unchanged.
    ///
    /// # Errors
    /// As [`Self::receive`] and [`crate::initial::open`]; a message that is not an initial one is returned as received.
    pub fn receive_initial(&mut self, bytes: &[u8]) -> Result<Unprotected, Error> {
        let mut u = unprotect(
            self.generation,
            &self.keys,
            self.connection,
            self.recv_dir(),
            self.rx,
            bytes,
        )?;
        if self.generation == Generation::Nr
            && self.role == Role::Network
            && crate::initial::Kind::of(&u.plain).is_some()
            && let crate::initial::Opened::Message(inner) =
                crate::initial::open(&self.keys, self.connection, u.count, &u.plain)?
        {
            u.plain = inner;
        }
        self.rx = Some(u.count);
        Ok(u)
    }

    /// Verifies, deciphers and accepts one message; a failure leaves the state unchanged.
    pub fn receive(&mut self, bytes: &[u8]) -> Result<Unprotected, Error> {
        let u = unprotect(
            self.generation,
            &self.keys,
            self.connection,
            self.recv_dir(),
            self.rx,
            bytes,
        )?;
        self.rx = Some(u.count);
        Ok(u)
    }
}
