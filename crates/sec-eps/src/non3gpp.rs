//! Key derivations of TS 33.402 Annex A: CK'/IK' (shared with 5G EAP-AKA'), the WLCP key and the MSK of unauthenticated
//! emergency sessions. The EAP-AKA' protocol and key hierarchy itself is in [`crate::eap_aka_prime`].

use sec_core::{KdfInput, Key256, kdf::most_significant, secret_newtype};

use crate::{
    eap_aka_prime::Emsk,
    keys::{Ck, Ik},
};

secret_newtype!(
    WlcpKey,
    32,
    "The WLCP key: the DTLS pre-shared key that protects WLCP between the UE and the TWAG (TS 33.402 A.3, 7.2.3.2.3)."
);
secret_newtype!(
    EmergencyMsk,
    32,
    "The MSK of an unauthenticated emergency session over WLAN (TS 33.402 A.4): 256 bits, the full KDF output (**verify**: the clause names no truncation)."
);

/// TS 33.402 A.3 input: `FC = 0x21, P0 = "wlcp-key" (8 octets)`.
pub fn wlcp_key_input() -> KdfInput {
    KdfInput::new(0x21, vec![b"wlcp-key".to_vec()])
}

/// TS 33.402 A.3: the WLCP key, `KDF(EMSK, FC = 0x21, P0 = "wlcp-key")`. The input key is the whole 512-bit EMSK and no
/// truncation is stated, so the 256-bit output is the key (**verify** against the TWAN profile if a shorter PSK is needed).
pub fn wlcp_key(emsk: &Emsk) -> WlcpKey {
    WlcpKey::new(*wlcp_key_input().derive_fixed(emsk.expose()).expose())
}

/// TS 33.402 A.4 input: `FC = 0x22, P0 = "unauth-emer" (11 octets)`.
pub fn emergency_msk_input() -> KdfInput {
    KdfInput::new(0x22, vec![b"unauth-emer".to_vec()])
}

/// TS 33.402 A.4: the MSK for unauthenticated emergency sessions over WLAN, `KDF(IMEI, FC = 0x22, P0 = "unauth-emer")`.
///
/// "The input key shall be the IMEI of the UE": the clause does not give the encoding of the IMEI as a key, so the caller passes
/// the octets (for example the 15 ASCII digits, or the TBCD form of TS 23.003) and the choice must match the peer (**verify**).
pub fn emergency_msk(imei: &[u8]) -> EmergencyMsk {
    EmergencyMsk::new(*emergency_msk_input().derive_fixed(imei).expose())
}

/// TS 33.402 A.2 input: `FC = 0x20, P0 = access network identity (variable), P1 = SQN ⊕ AK (6 octets)`.
///
/// For EPS non-3GPP access P0 is the access network identity of TS 24.302 clause 8.1.1 (UTF-8, no terminating null); for 5G
/// (TS 33.501 A.3) the serving network name is used as the value of P0.
pub fn ck_ik_prime_input(access_network_identity: &[u8], sqn_xor_ak: &[u8; 6]) -> KdfInput {
    KdfInput::new(
        0x20,
        vec![access_network_identity.to_vec(), sqn_xor_ak.to_vec()],
    )
}

fn split(out: &Key256) -> (Ck, Ik) {
    let o = out.expose();
    (
        Ck::new(most_significant::<16>(out)),
        Ik::new(o[16..].try_into().expect("16 octets")),
    )
}

/// TS 33.402 A.2: CK' and IK' from CK ‖ IK, the access network identity (or the serving network name in 5G) and SQN ⊕ AK.
/// The KDF output is split: CK' is the 128 most significant bits and IK' the 128 least significant bits.
pub fn ck_ik_prime(
    ck: &Ck,
    ik: &Ik,
    access_network_identity: &[u8],
    sqn_xor_ak: &[u8; 6],
) -> (Ck, Ik) {
    let mut key = zeroize::Zeroizing::new([0u8; 32]);
    key[..16].copy_from_slice(ck.expose());
    key[16..].copy_from_slice(ik.expose());
    split(&ck_ik_prime_input(access_network_identity, sqn_xor_ak).derive_fixed(&*key))
}
