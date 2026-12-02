//! KIAB for the F1 interface of an IAB-node (TS 33.501 Annex M.3.3.2 and A.23).
//!
//! The IAB-node (its IAB-UE function) and the IAB-donor-CU derive the same KIAB from the key they share after Phase-1 and use it as
//! the IKEv2 pre-shared key for F1 (the PSK ID type is ID_IPV4_ADDR / ID_IPV6_ADDR with the IAB-node DU address, M.3.3.2). The input
//! key is the one that is in possession of both sides:
//!
//! | situation | KEY |
//! |---|---|
//! | after the IAB-UE setup (Phase-1), also the donor as MN of NR-DC | [`IabBase::Kgnb`] |
//! | the donor is the SN of EN-DC | [`IabBase::SKgnb`] (the S-KgNB of TS 33.401 A.19) |
//! | the donor is the SN of NR-DC | [`IabBase::Ksn`] |
//!
//! With CP-UP separation of the donor-CU there are two keys, one per address: KIAB-CU-CP for the F1 between the node's DU and the
//! CU-CP and KIAB-CU-UP for the CU-UP; only P0 differs. The donor identifies the node's context (KgNB) by the DU IP address; an
//! address change (MOBIKE, M.5) keeps the old KIAB associated with the new address.

use crate::{
    Error,
    annex_a::kiab,
    keys::{Kgnb, Kiab, Ksn},
};
use sec_eps::keys::SKenb;

/// The key KIAB is derived from.
#[derive(Debug, Clone, Copy)]
pub enum IabBase<'a> {
    /// KgNB of the IAB-UE.
    Kgnb(&'a Kgnb),
    /// S-KgNB (EN-DC secondary node).
    SKgnb(&'a SKenb),
    /// KSN (NR-DC secondary node).
    Ksn(&'a Ksn),
}

impl IabBase<'_> {
    fn bytes(&self) -> &[u8; 32] {
        match self {
            Self::Kgnb(k) => k.expose(),
            Self::SKgnb(k) => k.expose(),
            Self::Ksn(k) => k.expose(),
        }
    }
}

fn ip(octets: &[u8], what: &'static str) -> Result<(), Error> {
    if matches!(octets.len(), 4 | 16) {
        Ok(())
    } else {
        Err(Error::InvalidParameter(what))
    }
}

/// KIAB for one donor address and the node's DU address (raw IPv4 or IPv6 octets; **verify**: A.23 does not state the coding).
pub fn kiab_for(base: IabBase<'_>, donor_ip: &[u8], node_du_ip: &[u8]) -> Result<Kiab, Error> {
    ip(donor_ip, "the IAB-donor-CU address must be 4 or 16 octets")?;
    ip(node_du_ip, "the IAB-node DU address must be 4 or 16 octets")?;
    Ok(kiab(base.bytes(), donor_ip, node_du_ip))
}

/// KIAB-CU-CP and KIAB-CU-UP for a donor-CU with separate control and user plane addresses.
pub fn kiab_cu_cp_up(
    base: IabBase<'_>,
    cu_cp_ip: &[u8],
    cu_up_ip: &[u8],
    node_du_ip: &[u8],
) -> Result<(Kiab, Kiab), Error> {
    Ok((
        kiab_for(base, cu_cp_ip, node_du_ip)?,
        kiab_for(base, cu_up_ip, node_du_ip)?,
    ))
}
