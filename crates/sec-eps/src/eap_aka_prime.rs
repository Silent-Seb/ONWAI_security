//! EAP-AKA' (RFC 5448, updated by RFC 9048) as profiled by TS 33.402 (4G non-3GPP access) and TS 33.501 Annex F (5G).
//!
//! The protocol is the same in 4G and 5G; only the **network name** carried in AT_KDF_INPUT and the **identity** used in the key
//! derivation differ, and the callers supply both: `sec-eps` users pass the access network identity of TS 24.302 (**verify**, not
//! a local specification), `sec-5gs` passes the serving network name and the SUPI-based identity of Annex F.3.
//!
//! * [`prf_prime`], [`derive_keys`]: `MK = PRF'(IK'|CK', "EAP-AKA'"|Identity)` split into K_encr, K_aut, K_re, MSK and EMSK
//!   (RFC 5448 §3.3, §3.4.1).
//! * [`AvPrime`], [`generate_av_prime`]: the home network's transformed vector `(RAND, AUTN, XRES, CK', IK')`, AMF separation bit
//!   forced to 1 (TS 33.402 §6.2 step 10, TS 33.501 §6.1.3.1 step 1-2).
//! * [`Server`] and [`Peer`]: the EAP server (3GPP AAA server / AUSF) and the EAP peer (UE) for the full-authentication exchange,
//!   including AT_KDF negotiation, AUTN rejection, synchronisation failure and the error packets of RFC 4187 §6.3.
//!
//! **Not implemented:** fast re-authentication (EAP-Request/AKA-Reauthentication, AT_COUNTER, K_re use; TS 33.501 NOTE 1 of
//! Annex F.3: "not supported in 5GS"), pseudonyms (AT_NEXT_PSEUDONYM, AT_ENCR_DATA), the AKA-Identity round, protected result
//! indications (AT_RESULT_IND) and the notification round except the failure notification of the server and the peer's answer.
//! The codec in [`crate::eap`] parses those attributes; the state machines here do not act on them.
//!
//! The key `IK'|CK'` of the PRF' puts **IK' first** (RFC 5448 §3.3). Test vectors: RFC 5448 Appendix C (= RFC 9048 Appendix D).

use sec_aka::{
    AkaAlgorithm, Amf, Res, Sqn,
    auc::{Auc, Quintet},
    autn::{Auts, parse_autn, with_separation_bit},
    sqn::SqnPolicy,
    usim::{AuthFailure, Usim},
};
use sec_core::{Autn, Rand, kdf::hmac_sha256, secret_newtype};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{
    eap::{
        self, AkaPacket, Attribute, CLIENT_ERROR_UNABLE_TO_PROCESS, Code, Eap, EapError,
        NOTIFICATION_GENERAL_FAILURE, TYPE_AKA_PRIME, at, subtype,
    },
    keys::{Ck, Ik},
    non3gpp::ck_ik_prime,
};

secret_newtype!(
    KEncr,
    16,
    "K_encr: the 128-bit key of AT_ENCR_DATA (RFC 5448 §3.3, MK bits 0..127)."
);
secret_newtype!(
    KAut,
    32,
    "K_aut: the 256-bit key of AT_MAC (RFC 5448 §3.3, MK bits 128..383)."
);
secret_newtype!(
    KRe,
    32,
    "K_re: the 256-bit fast re-authentication key (RFC 5448 §3.3, MK bits 384..639)."
);
secret_newtype!(
    Msk,
    64,
    "MSK: the 512-bit Master Session Key (RFC 5448 §3.3, MK bits 640..1151); in 4G non-3GPP access it is the IKEv2 or WLAN key."
);
secret_newtype!(
    Emsk,
    64,
    "EMSK: the 512-bit Extended Master Session Key (RFC 5448 §3.3, MK bits 1152..1663). In 5G its 256 most significant bits are KAUSF."
);

/// The value of AT_KDF that selects the default key derivation function (RFC 5448 §3.2).
pub const KDF_DEFAULT: u16 = 1;

/// The five keys the full authentication produces.
#[derive(Clone, PartialEq, Eq)]
pub struct Keys {
    /// K_encr.
    pub k_encr: KEncr,
    /// K_aut.
    pub k_aut: KAut,
    /// K_re.
    pub k_re: KRe,
    /// MSK.
    pub msk: Msk,
    /// EMSK.
    pub emsk: Emsk,
}

impl core::fmt::Debug for Keys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Keys(****)")
    }
}

/// `PRF'(K, S) = T1 | T2 | …` with `T1 = HMAC-SHA-256(K, S | 0x01)` and `Tn = HMAC-SHA-256(K, T(n-1) | S | n)`
/// (RFC 5448 §3.4.1), truncated to `len` octets. `K` is 256 bits. At most 255 blocks (8160 octets), as the counter is one octet.
pub fn prf_prime(k: &[u8; 32], s: &[u8], len: usize) -> Zeroizing<Vec<u8>> {
    assert!(len <= 255 * 32, "PRF' counter is one octet");
    let mut out = Zeroizing::new(Vec::with_capacity(len + 32));
    let mut prev: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    let mut n = 1u8;
    while out.len() < len {
        let mut data = Zeroizing::new(Vec::with_capacity(prev.len() + s.len() + 1));
        data.extend_from_slice(&prev);
        data.extend_from_slice(s);
        data.push(n);
        let t = Zeroizing::new(hmac_sha256(k, &data));
        out.extend_from_slice(&*t);
        prev = Zeroizing::new(t.to_vec());
        n = n.wrapping_add(1);
    }
    out.truncate(len);
    out
}

/// The string `S = "EAP-AKA'" | Identity` of the full authentication (the identity as the caller defines it, RFC 5448 §3.3;
/// 5G: TS 33.501 Annex F.3).
pub fn mk_input(identity: &[u8]) -> Vec<u8> {
    [b"EAP-AKA'".as_slice(), identity].concat()
}

/// `MK = PRF'(IK'|CK', "EAP-AKA'"|Identity)`, 1664 bits, split into the five keys (RFC 5448 §3.3).
pub fn derive_keys(ck_prime: &Ck, ik_prime: &Ik, identity: &[u8]) -> Keys {
    let mut k = Zeroizing::new([0u8; 32]);
    k[..16].copy_from_slice(ik_prime.expose());
    k[16..].copy_from_slice(ck_prime.expose());
    let mk = prf_prime(&k, &mk_input(identity), 208);
    let part = |from: usize, len: usize| &mk[from..from + len];
    Keys {
        k_encr: KEncr::new(part(0, 16).try_into().expect("16")),
        k_aut: KAut::new(part(16, 32).try_into().expect("32")),
        k_re: KRe::new(part(48, 32).try_into().expect("32")),
        msk: Msk::new(part(80, 64).try_into().expect("64")),
        emsk: Emsk::new(part(144, 64).try_into().expect("64")),
    }
}

/// Whether a locally known network name matches the one received in AT_KDF_INPUT (RFC 5448 §3.1): both are split at colons,
/// surplus trailing fields of the longer one are ignored, and the remaining fields must be equal. So `""`, `"FOO"` and
/// `"FOO:BAR"` all match `"FOO:BAR"`.
#[must_use = "a false result means the acknowledgement MAC is wrong; ignoring it skips the check"]
pub fn network_name_matches(local: &[u8], received: &[u8]) -> bool {
    let (mut a, mut b) = (local.split(|&c| c == b':'), received.split(|&c| c == b':'));
    // the empty name has one empty field; it matches anything (its only field is compared as a prefix of nothing)
    if local.is_empty() {
        return true;
    }
    loop {
        match (a.next(), b.next()) {
            (Some(x), Some(y)) if x == y => {}
            (Some(_), Some(_)) => return false,
            _ => return true,
        }
    }
}

/// An authentication vector transformed for EAP-AKA': `(RAND, AUTN, XRES, CK', IK')` (TS 33.402 §6.2 step 10).
pub struct AvPrime {
    /// RAND.
    pub rand: Rand,
    /// AUTN with the AMF separation bit set to 1.
    pub autn: Autn,
    /// XRES.
    pub xres: Res,
    /// CK' (TS 33.402 A.2).
    pub ck_prime: Ck,
    /// IK' (TS 33.402 A.2).
    pub ik_prime: Ik,
}

impl core::fmt::Debug for AvPrime {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "AvPrime(rand: {:?}, autn: {:?}, ****)",
            self.rand, self.autn
        )
    }
}

/// The home network's side (HSS/ARPF): makes the AKA vector with the AMF separation bit forced to 1 (RFC 5448 §3.3) and replaces
/// CK and IK by CK' and IK' for `network_name` (access network identity in 4G, serving network name in 5G).
pub fn generate_av_prime<A: AkaAlgorithm>(
    auc: &Auc<A>,
    network_name: &[u8],
    rand: &Rand,
    sqn: &Sqn,
    amf: &Amf,
) -> AvPrime {
    let q = auc.generate(rand, sqn, &with_separation_bit(amf, true));
    transform(q, network_name)
}

/// CK'/IK' for an existing quintet (its AUTN must already carry the separation bit).
pub fn transform(q: Quintet, network_name: &[u8]) -> AvPrime {
    let sx = parse_autn(&q.autn).sqn_xor_ak;
    let (ck, ik) = (Ck::new(*q.ck.expose()), Ik::new(*q.ik.expose()));
    let (ck_prime, ik_prime) = ck_ik_prime(&ck, &ik, network_name, &sx);
    AvPrime {
        rand: q.rand,
        autn: q.autn,
        xres: q.xres,
        ck_prime,
        ik_prime,
    }
}

fn aka_packet(code: Code, identifier: u8, subtype: u8, attributes: Vec<Attribute>) -> AkaPacket {
    AkaPacket {
        code,
        identifier,
        eap_type: TYPE_AKA_PRIME,
        subtype,
        attributes,
    }
}

fn kdf_attributes(kdfs: &[u16]) -> Vec<Attribute> {
    kdfs.iter().map(|&k| Attribute::kdf(k)).collect()
}

fn with_mac(p: AkaPacket, k_aut: &KAut) -> Result<Vec<u8>, EapError> {
    let mut raw = p.encode()?;
    eap::fill_mac(&mut raw, k_aut.expose(), &[])?;
    Ok(raw)
}

/// Why the server ended the exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureReason {
    /// The peer sent EAP-Response/AKA-Authentication-Reject (it did not accept AUTN).
    PeerRejectedAutn,
    /// The peer sent EAP-Response/AKA-Client-Error with this code.
    ClientError(u16),
    /// AT_MAC of the response did not verify, or the AT_KDF change was not acceptable.
    BadMac,
    /// AT_RES differs from XRES.
    ResMismatch,
    /// The response was malformed or not the expected message.
    Malformed,
}

/// What the server does after a peer message.
#[derive(Debug)]
pub enum ServerEvent {
    /// The peer asked for another AT_KDF value; send this new EAP-Request/AKA'-Challenge (same RAND/AUTN, new AT_KDF list).
    Retry(Vec<u8>),
    /// The peer's RES matches: send `eap_success` and use `keys` (4G: MSK to the access network, 5G: EMSK to KAUSF).
    Success {
        /// The EAP-Success packet.
        eap_success: Vec<u8>,
        /// All keys of the exchange.
        keys: Box<Keys>,
    },
    /// The peer reports a sequence-number failure. The caller verifies the AUTS with [`Auc::resync`], resets SQNHE, makes a new
    /// vector and starts a new [`Server`].
    SynchronizationFailure(Auts),
    /// Send this EAP-Request/AKA'-Notification (a failure notification, no AT_MAC); after the peer's answer
    /// ([`Server::handle`] returns [`ServerEvent::Failed`]) send EAP-Failure. RFC 4187 §6.3.2.
    Notify {
        /// The notification packet.
        packet: Vec<u8>,
        /// The reason, for logging.
        reason: FailureReason,
    },
    /// Send this EAP-Failure packet: the exchange is over.
    Failed {
        /// The EAP-Failure packet.
        eap_failure: Vec<u8>,
        /// The reason, for logging.
        reason: FailureReason,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServerState {
    Challenged,
    Notified(FailureReason),
    Done,
}

/// The EAP server of one authentication (3GPP AAA server in 4G, AUSF in 5G).
pub struct Server {
    identifier: u8,
    rand: Rand,
    autn: Autn,
    xres: Res,
    network_name: Vec<u8>,
    offer: Vec<u16>,
    keys: Keys,
    state: ServerState,
}

impl core::fmt::Debug for Server {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Server(id: {}, ****)", self.identifier)
    }
}

impl Server {
    /// Builds the EAP-Request/AKA'-Challenge for `av`.
    ///
    /// * `network_name` goes into AT_KDF_INPUT and must be the one used for `av` (non-empty, RFC 5448 §3.1).
    /// * `identity` is the identity of the key derivation (4G: as sent by the peer; 5G: Annex F.3).
    /// * `kdf_offer` lists AT_KDF values by preference; it must start with [`KDF_DEFAULT`] if you want no negotiation, and may
    ///   contain others, but only the default function is implemented.
    ///
    /// Returns the server state and the encoded request (AT_RAND, AT_AUTN, AT_KDF_INPUT, AT_KDF…, AT_MAC).
    pub fn challenge(
        av: AvPrime,
        network_name: &[u8],
        identity: &[u8],
        identifier: u8,
        kdf_offer: &[u16],
    ) -> Result<(Self, Vec<u8>), EapError> {
        if network_name.is_empty() || kdf_offer.is_empty() || !kdf_offer.contains(&KDF_DEFAULT) {
            return Err(EapError::BadValue(at::KDF_INPUT));
        }
        let keys = derive_keys(&av.ck_prime, &av.ik_prime, identity);
        let s = Self {
            identifier,
            rand: av.rand,
            autn: av.autn,
            xres: av.xres,
            network_name: network_name.to_vec(),
            offer: kdf_offer.to_vec(),
            keys,
            state: ServerState::Challenged,
        };
        let raw = s.request()?;
        Ok((s, raw))
    }

    fn request(&self) -> Result<Vec<u8>, EapError> {
        let mut attrs = vec![
            Attribute::rand(&self.rand),
            Attribute::autn(&self.autn),
            Attribute::kdf_input(&self.network_name)?,
        ];
        attrs.extend(kdf_attributes(&self.offer));
        attrs.push(Attribute::mac_placeholder());
        with_mac(
            aka_packet(Code::Request, self.identifier, subtype::CHALLENGE, attrs),
            &self.keys.k_aut,
        )
    }

    /// The keys, available as soon as the challenge is built (they only become valid output after [`ServerEvent::Success`]).
    pub fn keys(&self) -> &Keys {
        &self.keys
    }

    fn fail_notify(&mut self, reason: FailureReason) -> Result<ServerEvent, EapError> {
        self.state = ServerState::Notified(reason);
        self.identifier = self.identifier.wrapping_add(1);
        let p = aka_packet(
            Code::Request,
            self.identifier,
            subtype::NOTIFICATION,
            vec![Attribute::notification(NOTIFICATION_GENERAL_FAILURE)],
        );
        Ok(ServerEvent::Notify {
            packet: p.encode()?,
            reason,
        })
    }

    fn fail_now(&mut self, reason: FailureReason) -> Result<ServerEvent, EapError> {
        self.state = ServerState::Done;
        Ok(ServerEvent::Failed {
            eap_failure: Eap::Failure {
                identifier: self.identifier,
            }
            .encode()?,
            reason,
        })
    }

    /// Processes a response from the peer.
    ///
    /// Packets with another EAP Identifier than the outstanding request are an error (RFC 3748 §4.1: discard them).
    /// Malformed packets that carry a valid framing make the server issue a failure notification (RFC 4187 §6.3.2).
    pub fn handle(&mut self, response: &[u8]) -> Result<ServerEvent, EapError> {
        if self.state == ServerState::Done {
            return Err(EapError::Unexpected("exchange already finished"));
        }
        let pkt = match Eap::parse(response)? {
            Eap::Aka(p) if p.code == Code::Response && p.eap_type == TYPE_AKA_PRIME => p,
            _ => return self.fail_notify(FailureReason::Malformed),
        };
        if pkt.identifier != self.identifier {
            return Err(EapError::Unexpected(
                "identifier does not match the request",
            ));
        }
        match self.state {
            ServerState::Done => Err(EapError::Unexpected("exchange already finished")),
            ServerState::Notified(reason) => {
                if pkt.subtype == subtype::NOTIFICATION {
                    self.fail_now(reason)
                } else {
                    self.fail_now(FailureReason::Malformed)
                }
            }
            ServerState::Challenged => self.handle_challenge_response(response, &pkt),
        }
    }

    fn handle_challenge_response(
        &mut self,
        raw: &[u8],
        pkt: &AkaPacket,
    ) -> Result<ServerEvent, EapError> {
        if pkt.check_known().is_err() {
            return self.fail_notify(FailureReason::Malformed);
        }
        match pkt.subtype {
            subtype::AUTHENTICATION_REJECT => self.fail_now(FailureReason::PeerRejectedAutn),
            subtype::CLIENT_ERROR => {
                let code = pkt
                    .client_error_code()
                    .unwrap_or(CLIENT_ERROR_UNABLE_TO_PROCESS);
                self.fail_now(FailureReason::ClientError(code))
            }
            subtype::SYNCHRONIZATION_FAILURE => {
                // RFC 5448 §3.2: the response repeats the AT_KDF attributes of the request; a difference is a MAC failure
                match (pkt.auts(), pkt.kdfs()) {
                    (Ok(auts), Ok(kdfs)) if kdfs == self.offer => {
                        self.state = ServerState::Done;
                        Ok(ServerEvent::SynchronizationFailure(auts))
                    }
                    (Ok(_), Ok(_)) => self.fail_notify(FailureReason::BadMac),
                    _ => self.fail_notify(FailureReason::Malformed),
                }
            }
            subtype::CHALLENGE if pkt.get(at::MAC).ok().flatten().is_none() => self.kdf_change(pkt),
            subtype::CHALLENGE => {
                match eap::verify_mac(raw, self.keys.k_aut.expose(), &[]) {
                    Ok(true) => {}
                    _ => return self.fail_notify(FailureReason::BadMac),
                }
                let Ok(res) = pkt.res() else {
                    return self.fail_notify(FailureReason::Malformed);
                };
                let ok = res.len() == self.xres.as_bytes().len()
                    && bool::from(res.ct_eq(self.xres.as_bytes()));
                if !ok {
                    return self.fail_notify(FailureReason::ResMismatch);
                }
                self.state = ServerState::Done;
                Ok(ServerEvent::Success {
                    eap_success: Eap::Success {
                        identifier: self.identifier,
                    }
                    .encode()?,
                    keys: Box::new(self.keys.clone()),
                })
            }
            _ => self.fail_notify(FailureReason::Malformed),
        }
    }

    /// RFC 5448 §3.2: a response with just AT_KDF asks for another function. The first offered value is not a valid choice;
    /// otherwise the chosen one is put first and the whole list kept after it, and the challenge is sent again.
    fn kdf_change(&mut self, pkt: &AkaPacket) -> Result<ServerEvent, EapError> {
        let chosen = match pkt.kdfs().as_deref() {
            Ok([k]) if pkt.attributes.len() == 1 => *k,
            _ => return self.fail_notify(FailureReason::Malformed),
        };
        // only the default function is implemented here, and the peer must pick one of the offer other than the first
        if chosen == self.offer[0] || !self.offer.contains(&chosen) || chosen != KDF_DEFAULT {
            return self.fail_notify(FailureReason::BadMac);
        }
        self.offer.insert(0, chosen);
        self.identifier = self.identifier.wrapping_add(1);
        Ok(ServerEvent::Retry(self.request()?))
    }
}

/// What the peer does with a request.
#[derive(Debug)]
pub enum PeerAction {
    /// AUTN accepted and AT_MAC verified: send `response` (AT_RES, AT_MAC) and use `keys`. The keys are final only once EAP-Success
    /// arrives ([`Peer::finish`]).
    Challenge {
        /// The encoded EAP-Response/AKA'-Challenge.
        response: Vec<u8>,
        /// All keys of the exchange.
        keys: Box<Keys>,
    },
    /// The server's first AT_KDF is not supported but another is: send `response` (only AT_KDF) and wait for a new request.
    KdfChange {
        /// The encoded EAP-Response/AKA'-Challenge with a single AT_KDF.
        response: Vec<u8>,
    },
    /// AUTN is not acceptable (separation bit, MAC, empty network name, unsupported KDF, network-name policy): send the
    /// EAP-Response/AKA'-Authentication-Reject, the server then sends EAP-Failure.
    AuthenticationReject {
        /// The encoded response.
        response: Vec<u8>,
    },
    /// The SQN is not fresh: send the EAP-Response/AKA'-Synchronization-Failure (AT_AUTS and the AT_KDF attributes of the request).
    SynchronizationFailure {
        /// The encoded response.
        response: Vec<u8>,
        /// The AUTS it carries.
        auts: Auts,
    },
    /// Anything else wrong with the request (RFC 4187 §6.3.1): send the EAP-Response/AKA'-Client-Error, code 0.
    ClientError {
        /// The encoded response.
        response: Vec<u8>,
        /// What was wrong, for logging.
        reason: &'static str,
    },
    /// A server notification: send this EAP-Response/AKA'-Notification (RFC 4187 §6.1).
    Notification {
        /// The encoded response.
        response: Vec<u8>,
        /// The code of the server's AT_NOTIFICATION.
        code: u16,
    },
}

/// The outcome of a final EAP-Success or EAP-Failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Final {
    /// EAP-Success after a Challenge round the peer answered: the keys are valid.
    Success,
    /// EAP-Failure after the peer's own reject/error or a failure notification.
    Failure,
    /// Not acceptable at this point; ignore the packet (RFC 4187 §6.3.3, §6.3.4).
    Discard,
}

/// What the peer does with the network name of AT_KDF_INPUT (RFC 5448 §3.1: "the peer SHOULD have a configurable policy").
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum NetworkNamePolicy {
    /// Use whatever the server sends.
    #[default]
    AcceptAny,
    /// The received name must match the local one by the field-wise prefix rule of [`network_name_matches`]. A mismatch is
    /// treated like an incorrect AUTN.
    Prefix(Vec<u8>),
    /// The received name must equal the local one exactly (5G: the serving network name, TS 33.501 §6.1.1.4).
    Exact(Vec<u8>),
}

impl NetworkNamePolicy {
    fn accepts(&self, received: &[u8]) -> bool {
        match self {
            Self::AcceptAny => true,
            Self::Prefix(local) => network_name_matches(local, received),
            Self::Exact(local) => local == received,
        }
    }
}

/// The EAP peer (the UE's ME with its USIM).
#[derive(Debug, Default)]
pub struct Peer {
    policy: NetworkNamePolicy,
    seen_kdfs: Option<Vec<u16>>,
    requested_kdf: Option<(u16, Vec<u16>)>,
    answered: bool,
    failed: bool,
}

impl Peer {
    /// A peer with a network-name policy. A received AT_KDF_INPUT that the policy rejects is treated like an incorrect AUTN
    /// (RFC 5448 §3.1); with [`NetworkNamePolicy::AcceptAny`] the received name is used as it is.
    pub fn new(policy: NetworkNamePolicy) -> Self {
        Self {
            policy,
            ..Self::default()
        }
    }

    fn error(identifier: u8, subtype_: u8, attrs: Vec<Attribute>) -> Result<Vec<u8>, EapError> {
        aka_packet(Code::Response, identifier, subtype_, attrs).encode()
    }

    fn client_error(
        &mut self,
        identifier: u8,
        reason: &'static str,
    ) -> Result<PeerAction, EapError> {
        self.failed = true;
        Ok(PeerAction::ClientError {
            response: Self::error(
                identifier,
                subtype::CLIENT_ERROR,
                vec![Attribute::client_error_code(CLIENT_ERROR_UNABLE_TO_PROCESS)],
            )?,
            reason,
        })
    }

    fn reject(&mut self, identifier: u8) -> Result<PeerAction, EapError> {
        self.failed = true;
        Ok(PeerAction::AuthenticationReject {
            response: Self::error(identifier, subtype::AUTHENTICATION_REJECT, vec![])?,
        })
    }

    /// Processes an EAP-Request of Type 50: the Challenge or a Notification.
    ///
    /// `identity_for` receives the network name of AT_KDF_INPUT and returns the identity of the key derivation
    /// (5G: the identity of TS 33.501 Annex F.3, chosen by the "5G:" prefix; 4G: the identity sent to the network).
    ///
    /// Errors are only returned when the packet cannot be answered at all (framing broken, not an EAP-AKA' request).
    pub fn handle_request<A: AkaAlgorithm, P: SqnPolicy>(
        &mut self,
        raw: &[u8],
        usim: &mut Usim<A, P>,
        identity_for: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> Result<PeerAction, EapError> {
        let pkt = match Eap::parse(raw)? {
            Eap::Aka(p) if p.code == Code::Request && p.eap_type == TYPE_AKA_PRIME => p,
            _ => return Err(EapError::Unexpected("not an EAP-Request of type EAP-AKA'")),
        };
        let id = pkt.identifier;
        if pkt.check_known().is_err() {
            return self.client_error(id, "unrecognised non-skippable attribute");
        }
        match pkt.subtype {
            subtype::CHALLENGE => self.challenge(raw, &pkt, usim, identity_for),
            subtype::NOTIFICATION => self.notification(&pkt),
            _ => self.client_error(id, "unexpected subtype"),
        }
    }

    fn challenge<A: AkaAlgorithm, P: SqnPolicy>(
        &mut self,
        raw: &[u8],
        pkt: &AkaPacket,
        usim: &mut Usim<A, P>,
        identity_for: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> Result<PeerAction, EapError> {
        let id = pkt.identifier;
        let (Ok(rand), Ok(autn), Ok(kdfs), Ok(Some(network_name)), true) = (
            pkt.rand(),
            pkt.autn(),
            pkt.kdfs(),
            pkt.kdf_input(),
            pkt.get(at::MAC).is_ok_and(|m| m.is_some()),
        ) else {
            return self.client_error(id, "missing, duplicate or malformed attribute");
        };
        // AT_KDF and AT_KDF_INPUT: missing, empty or unusable means "as if AUTN had been incorrect" (RFC 5448 §3.1-3.3)
        if kdfs.is_empty() || network_name.is_empty() {
            return self.reject(id);
        }
        // RFC 5448 §3.2: AT_KDF negotiation
        if let Some((wanted, original)) = self.requested_kdf.take() {
            let mut expected = vec![wanted];
            expected.extend_from_slice(&original);
            if kdfs != expected {
                return self.client_error(id, "AT_KDF list changed beyond the requested change");
            }
        } else {
            if let Some(seen) = &self.seen_kdfs
                && *seen != kdfs
            {
                return self.client_error(id, "AT_KDF list changed without a request");
            }
            let mut sorted = kdfs.clone();
            sorted.sort_unstable();
            sorted.dedup();
            if sorted.len() != kdfs.len() {
                return self.reject(id);
            }
            if kdfs[0] != KDF_DEFAULT {
                if kdfs.contains(&KDF_DEFAULT) {
                    self.requested_kdf = Some((KDF_DEFAULT, kdfs));
                    return Ok(PeerAction::KdfChange {
                        response: Self::error(
                            id,
                            subtype::CHALLENGE,
                            vec![Attribute::kdf(KDF_DEFAULT)],
                        )?,
                    });
                }
                return self.reject(id);
            }
        }
        self.seen_kdfs = Some(kdfs.clone());
        if !self.policy.accepts(&network_name) {
            return self.reject(id);
        }
        match usim.authenticate(&rand, &autn) {
            Err(AuthFailure::SeparationBitNotSet | AuthFailure::MacFailure) => self.reject(id),
            Err(AuthFailure::SyncFailure(auts)) => {
                let mut attrs = vec![Attribute::auts(&auts)];
                attrs.extend(kdf_attributes(&kdfs));
                Ok(PeerAction::SynchronizationFailure {
                    response: Self::error(id, subtype::SYNCHRONIZATION_FAILURE, attrs)?,
                    auts,
                })
            }
            Ok(ok) => {
                let (ck_p, ik_p) = ck_ik_prime(
                    &Ck::new(*ok.ck.expose()),
                    &Ik::new(*ok.ik.expose()),
                    &network_name,
                    &ok.sqn_xor_ak,
                );
                let keys = derive_keys(&ck_p, &ik_p, &identity_for(&network_name));
                if !eap::verify_mac(raw, keys.k_aut.expose(), &[]).unwrap_or(false) {
                    return self.client_error(id, "invalid AT_MAC");
                }
                let response = with_mac(
                    aka_packet(
                        Code::Response,
                        id,
                        subtype::CHALLENGE,
                        vec![
                            Attribute::res(ok.res.as_bytes())?,
                            Attribute::mac_placeholder(),
                        ],
                    ),
                    &keys.k_aut,
                )?;
                self.answered = true;
                Ok(PeerAction::Challenge {
                    response,
                    keys: Box::new(keys),
                })
            }
        }
    }

    /// RFC 4187 §6.1: the peer answers every notification. Only failure notifications without AT_MAC (P bit set, before the
    /// Challenge round succeeded) are handled; a notification with the P bit clear needs K_aut state this peer does not keep.
    fn notification(&mut self, pkt: &AkaPacket) -> Result<PeerAction, EapError> {
        let id = pkt.identifier;
        let Ok(code) = pkt.notification() else {
            return self.client_error(id, "malformed AT_NOTIFICATION");
        };
        let p_bit = code & 0x4000 != 0;
        if !p_bit || pkt.get(at::MAC).ok().flatten().is_some() {
            return self.client_error(id, "notification after authentication is not supported");
        }
        if code & 0x8000 == 0 {
            self.failed = true;
        }
        Ok(PeerAction::Notification {
            response: Self::error(id, subtype::NOTIFICATION, vec![])?,
            code,
        })
    }

    /// Classifies an EAP-Success or EAP-Failure packet (RFC 4187 §6.3.3-6.3.4): Success counts only after the peer answered a
    /// valid Challenge, Failure only after a reject, client error or failure notification; anything else is to be discarded.
    pub fn finish(&self, raw: &[u8]) -> Result<Final, EapError> {
        Ok(match Eap::parse(raw)? {
            Eap::Success { .. } if self.answered && !self.failed => Final::Success,
            Eap::Failure { .. } if self.failed => Final::Failure,
            Eap::Success { .. } | Eap::Failure { .. } => Final::Discard,
            _ => return Err(EapError::Unexpected("not an EAP-Success or EAP-Failure")),
        })
    }
}
