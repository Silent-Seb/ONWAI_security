//! EAP-AKA' in the 5G system: the 3GPP profile of TS 33.501 Annex F on top of the protocol in [`sec_eps::eap_aka_prime`], and the
//! EAP-based KAUSF derivation (clause 6.1.3.1 steps 10-11, Annex B.2 for EAP-TLS).
//!
//! What the 5G profile fixes:
//!
//! * the network name of AT_KDF_INPUT is the **serving network name** (`5G:mnc…​.mcc….3gppnetwork.org`, clause 6.1.1.4), and CK'/IK'
//!   come from CK/IK, that name and SQN ⊕ AK (Annex A.3 = TS 33.402 A.2 with the SNN as P0);
//! * the identity of `MK = PRF'(IK'|CK', "EAP-AKA'"|Identity)` is **not** the one in the EAP messages but the SUPI: the IMSI digits
//!   (TS 23.003 clause 2.2) or the NAI (Annex F.3, [`identity_for_key_derivation`]), without the "0"/"6" prefix of RFC 5448;
//! * `KAUSF` is the 256 most significant bits of the EMSK, `KSEAF` follows from A.6 ([`kausf_from_emsk`], [`Confirmed`]);
//! * the SUCI travels outside EAP; the UE never reveals the SUPI in EAP (Table F.2-1), which the peer role here ensures by not
//!   implementing the AKA-Identity round at all.
//!
//! The roles wrap [`sec_eps::eap_aka_prime::{Server, Peer}`]; read that module for the packet flow and its limits (no fast
//! re-authentication, which TS 33.501 Annex F.3 NOTE 1 says 5GS does not support).
//!
//! The ABBA parameter, ngKSI and the KAMF derivation are outside EAP: the SEAF uses [`crate::aka5g::Seaf::derive_kamf`] with the
//! KSEAF delivered here, exactly as for 5G AKA.

use sec_aka::{
    AkaAlgorithm, Amf, Sqn,
    auc::Auc,
    sqn::SqnPolicy,
    usim::{AmfPolicy, Usim},
};
use sec_core::Rand;
use sec_eps::{
    eap::EapError,
    eap_aka_prime::{
        self as eap, AvPrime, Emsk, FailureReason, Final, KDF_DEFAULT, Keys, NetworkNamePolicy,
        Peer, PeerAction, Server, ServerEvent,
    },
};

use crate::{
    SnName, Supi,
    annex_a::kseaf,
    keys::{Kausf, Kseaf},
};

/// TS 33.501 Annex F.3: the identity of the EAP-AKA' key derivation for a 5G authentication.
///
/// For an IMSI it is the digit string of TS 23.003 clause 2.2 (no "0" prefix, unlike RFC 5448), for a network specific
/// identifier, GLI or GCI the NAI of clauses 28.7.2 / 28.15.2 / 28.16.2 (**verify**: TS 23.003 is not a local specification;
/// [`Supi`] already holds the text in that form). It applies whenever AT_KDF_INPUT starts with "5G:" and AT_KDF is 1.
pub fn identity_for_key_derivation(supi: &Supi) -> Vec<u8> {
    supi.p0().to_vec()
}

/// `KAUSF` from the EMSK: "the most significant 256 bits of EMSK" (TS 33.501 6.1.3.1 step 10, Annex B.2.1 step 20, and the same
/// for every EAP method that generates an EMSK: EAP-TLS, EAP-TTLS, Annex I methods).
///
/// For EAP-TLS the 64-octet EMSK comes from the TLS key exporter (RFC 5216 §2.3 for TLS 1.2, RFC 9190 §2.3 for TLS 1.3); this
/// crate does not run TLS, so the caller wraps those octets with [`Emsk::new`] and calls this function.
pub fn kausf_from_emsk(emsk: &Emsk) -> Kausf {
    Kausf::new(emsk.expose()[..32].try_into().expect("64 octets"))
}

/// The keys the 5G part of a successful EAP-AKA' authentication delivers.
pub struct Confirmed {
    /// KAUSF (stored by the AUSF under the home operator's policy, 6.1.1.1).
    pub kausf: Kausf,
    /// KSEAF, the anchor key sent to the SEAF (A.6).
    pub kseaf: Kseaf,
    /// All EAP-AKA' keys. In 5G only the EMSK is used; MSK is for the NSWO case (clause S.2.2) where no KAUSF is generated.
    pub eap_keys: Box<Keys>,
}

impl core::fmt::Debug for Confirmed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Confirmed(****)")
    }
}

impl Confirmed {
    fn from_keys(keys: Box<Keys>, snn: &SnName) -> Self {
        let kausf = kausf_from_emsk(&keys.emsk);
        let kseaf = kseaf(&kausf, snn);
        Self {
            kausf,
            kseaf,
            eap_keys: keys,
        }
    }
}

/// Step 1-2 of 6.1.3.1: the UDM/ARPF makes the vector with the AMF separation bit forced to 1 and replaces CK and IK by CK' and IK'
/// derived with the serving network name.
pub fn generate_av_prime<A: AkaAlgorithm>(
    auc: &Auc<A>,
    snn: &SnName,
    rand: &Rand,
    sqn: &Sqn,
    amf: &Amf,
) -> AvPrime {
    eap::generate_av_prime(auc, snn.as_bytes(), rand, sqn, amf)
}

/// What the AUSF does after a message of the UE (via the SEAF).
#[derive(Debug)]
pub enum AusfEvent {
    /// Send this EAP-Request/AKA'-Challenge again (the UE negotiated another AT_KDF).
    Retry(Vec<u8>),
    /// EAP-Success: the EAP-Success packet goes to the SEAF in the Nausf_UEAuthentication_Authenticate Response together with KSEAF
    /// (and the SUPI if the AUSF received a SUCI); the AUSF keeps KAUSF.
    Success {
        /// The EAP-Success packet.
        eap_success: Vec<u8>,
        /// The derived keys.
        confirmed: Box<Confirmed>,
    },
    /// Re-synchronise: verify the AUTS with [`Auc::resync`], reset SQNHE, make a new AV' and start again.
    SynchronizationFailure(sec_aka::autn::Auts),
    /// A failure notification to forward to the UE (no keys were released).
    Notify {
        /// The EAP-Request/AKA'-Notification.
        packet: Vec<u8>,
        /// The reason, for logging.
        reason: FailureReason,
    },
    /// An EAP-Failure to forward to the UE; the AUSF reports the failure to the UDM (6.1.4) and releases no key.
    Failed {
        /// The EAP-Failure packet.
        eap_failure: Vec<u8>,
        /// The reason, for logging.
        reason: FailureReason,
    },
}

/// The AUSF as EAP server for one 5G EAP-AKA' authentication (clause 6.1.3.1, steps 3, 8 and 10).
#[derive(Debug)]
pub struct EapAusf {
    server: Server,
    snn: SnName,
}

impl EapAusf {
    /// Step 3: builds the EAP-Request/AKA'-Challenge from the AV' the UDM returned. `supi` is the subscriber (known from the UDM
    /// response, also when the AUSF received a SUCI) and supplies the identity of the key derivation (Annex F.3).
    pub fn start(
        av: AvPrime,
        snn: &SnName,
        supi: &Supi,
        identifier: u8,
    ) -> Result<(Self, Vec<u8>), EapError> {
        let (server, request) = Server::challenge(
            av,
            snn.as_bytes(),
            &identity_for_key_derivation(supi),
            identifier,
            &[KDF_DEFAULT],
        )?;
        Ok((
            Self {
                server,
                snn: snn.clone(),
            },
            request,
        ))
    }

    /// Step 8 and 10: processes the EAP-Response forwarded by the SEAF. On a match the keys are derived and EAP-Success built.
    pub fn handle(&mut self, response: &[u8]) -> Result<AusfEvent, EapError> {
        Ok(match self.server.handle(response)? {
            ServerEvent::Retry(p) => AusfEvent::Retry(p),
            ServerEvent::Success { eap_success, keys } => AusfEvent::Success {
                eap_success,
                confirmed: Box::new(Confirmed::from_keys(keys, &self.snn)),
            },
            ServerEvent::SynchronizationFailure(a) => AusfEvent::SynchronizationFailure(a),
            ServerEvent::Notify { packet, reason } => AusfEvent::Notify { packet, reason },
            ServerEvent::Failed {
                eap_failure,
                reason,
            } => AusfEvent::Failed {
                eap_failure,
                reason,
            },
        })
    }
}

/// What the UE does with an EAP request.
#[derive(Debug)]
pub enum UeAction {
    /// Send this response in the NAS Authentication Response. The keys are held until [`EapUe::finish`] sees the EAP-Success
    /// (TS 33.501 NOTE 6: an implementation may already use them as a temporary context).
    Respond(Vec<u8>),
    /// The AUTN is not acceptable, the SQN is not fresh, the request was malformed, a notification arrived or another AT_KDF is
    /// wanted: send this response; `kind` says which. After a failure the EAP-Failure goes through [`EapUe::finish`].
    Error {
        /// The encoded response.
        response: Vec<u8>,
        /// Which kind of response it is, for the NAS cause of 6.1.3.3 (MAC failure, synch failure) or logging.
        kind: UeError,
    },
}

/// Which error response the UE produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UeError {
    /// EAP-Response/AKA'-Authentication-Reject: AUTN not acceptable (MAC failure or no separation bit).
    AuthenticationReject,
    /// EAP-Response/AKA'-Synchronization-Failure with this AUTS.
    SynchronizationFailure(sec_aka::autn::Auts),
    /// EAP-Response/AKA'-Client-Error.
    ClientError(&'static str),
    /// EAP-Response/AKA'-Notification to a failure notification.
    Notification(u16),
    /// A request to change AT_KDF (not usable here, since only function 1 exists, but a valid step of RFC 5448 §3.2).
    KdfChange,
}

/// The UE (ME and USIM) for 5G EAP-AKA'.
pub struct EapUe<A: AkaAlgorithm, P: SqnPolicy> {
    usim: Usim<A, P>,
    peer: Peer,
    supi: Supi,
    snn: SnName,
    pending: Option<Box<Keys>>,
}

impl<A: AkaAlgorithm, P: SqnPolicy> core::fmt::Debug for EapUe<A, P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EapUe(****)")
    }
}

impl<A: AkaAlgorithm, P: SqnPolicy> EapUe<A, P> {
    /// A UE with the SUPI it holds and the serving network name it constructed itself (6.1.1.4). The name received in AT_KDF_INPUT
    /// must equal it exactly; otherwise the UE rejects the AUTN.
    pub fn new(algo: A, sqn: P, supi: Supi, snn: SnName) -> Self {
        let policy = NetworkNamePolicy::Exact(snn.as_bytes().to_vec());
        Self {
            usim: Usim::new(algo, sqn, AmfPolicy::RequireSeparationBit),
            peer: Peer::new(policy),
            supi,
            snn,
            pending: None,
        }
    }

    /// The USIM (for its sequence-number state).
    pub fn usim(&self) -> &Usim<A, P> {
        &self.usim
    }

    /// Processes an EAP request forwarded in the NAS Authentication Request.
    pub fn handle_request(&mut self, raw: &[u8]) -> Result<UeAction, EapError> {
        let identity = identity_for_key_derivation(&self.supi);
        Ok(
            match self
                .peer
                .handle_request(raw, &mut self.usim, move |_| identity)?
            {
                PeerAction::Challenge { response, keys } => {
                    self.pending = Some(keys);
                    UeAction::Respond(response)
                }
                PeerAction::KdfChange { response } => UeAction::Error {
                    response,
                    kind: UeError::KdfChange,
                },
                PeerAction::AuthenticationReject { response } => UeAction::Error {
                    response,
                    kind: UeError::AuthenticationReject,
                },
                PeerAction::SynchronizationFailure { response, auts } => UeAction::Error {
                    response,
                    kind: UeError::SynchronizationFailure(auts),
                },
                PeerAction::ClientError { response, reason } => UeAction::Error {
                    response,
                    kind: UeError::ClientError(reason),
                },
                PeerAction::Notification { response, code } => UeAction::Error {
                    response,
                    kind: UeError::Notification(code),
                },
            },
        )
    }

    /// Processes EAP-Success or EAP-Failure. On success the UE derives KAUSF and KSEAF; the caller then derives KAMF from KSEAF,
    /// the ABBA parameter and the SUPI (A.7).
    pub fn finish(&mut self, raw: &[u8]) -> Result<UeFinal, EapError> {
        Ok(match self.peer.finish(raw)? {
            Final::Success => match self.pending.take() {
                Some(keys) => UeFinal::Success(Box::new(Confirmed::from_keys(keys, &self.snn))),
                None => UeFinal::Discard,
            },
            Final::Failure => {
                self.pending = None;
                UeFinal::Failure
            }
            Final::Discard => UeFinal::Discard,
        })
    }
}

/// The result of an EAP-Success or EAP-Failure at the UE.
#[derive(Debug)]
pub enum UeFinal {
    /// Authentication succeeded.
    Success(Box<Confirmed>),
    /// Authentication failed.
    Failure,
    /// The packet is not acceptable now; ignore it.
    Discard,
}
