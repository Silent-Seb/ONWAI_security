//! Key derivations of TS 33.402 that 4G non-3GPP access and 5G EAP-AKA' share.
//!
//! Step 8 of the README checklist adds the rest of this module (WLCP key, emergency MSK, EAP-AKA' key hierarchy). Only the
//! function that `sec-5gs` needs for its Annex A.3 is here for now.

use sec_core::{KdfInput, Key256, kdf::most_significant};

use crate::keys::{Ck, Ik};

/// TS 33.402 A.2 input: `FC = 0x20, P0 = access network identity (variable), P1 = SQN ⊕ AK (6 octets)`.
///
/// For EPS non-3GPP access P0 is the access network identity of TS 24.302 (**verify**, not a local specification); for 5G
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
