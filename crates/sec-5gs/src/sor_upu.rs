//! Protection of Steering of Roaming (TS 33.501 6.14) and of the UE Parameters Update (6.15): the AUSF and UE roles with their
//! counters.
//!
//! * **AUSF** ([`SorAusf`], [`UpuAusf`]): holds KAUSF and the counter. The counter starts at 1 when a fresh KAUSF is stored and is
//!   incremented for every MAC it computes: the first MAC uses 1, the counter then reads 2, and so on; 0 is never used. When it
//!   would wrap, the service is suspended ([`Error::CounterExhausted`]) until a fresh KAUSF (a new AUSF object) exists.
//!   With `ack_requested` the AUSF also returns the expected `XMAC-IUE` for the UDM to compare with the UE's acknowledgement.
//! * **UE** ([`SorUe`], [`UpuUe`]): holds KAUSF and the stored counter, which starts at 0 for a fresh KAUSF. A received counter must
//!   be **greater** than the stored one (so 0 is rejected too); the MAC is recomputed with the same function as the AUSF (A.17 / A.19)
//!   and compared in constant time; only after a successful check is the counter stored. The acknowledgement MAC (A.18 / A.20)
//!   uses that stored counter.
//!
//! The SoR header and the transparent-container layout (TS 24.501 9.11.3.51, 9.11.3.53A) are not parsed here: the caller passes the
//! header octet(s) and, for SoR, the container octets beyond octet 22 as `data`; for the UPU, the UE parameters update data
//! (from octet 23 of the container). [`crate::ue_containers`] does the parsing and building of the containers on top of these roles.

use subtle::ConstantTimeEq;

use crate::{
    Error,
    annex_a::{sor_mac_iausf, sor_mac_iue, upu_mac_iausf, upu_mac_iue},
    keys::{Kausf, SorMacIausf, SorMacIue, UpuMacIausf, UpuMacIue},
};

/// The result of one protection computation at the AUSF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Protected<M, A> {
    /// The counter value the MAC was computed with (sent to the UE).
    pub counter: u16,
    /// SoR-MAC-IAUSF / UPU-MAC-IAUSF.
    pub mac: M,
    /// SoR-XMAC-IUE / UPU-XMAC-IUE, when an acknowledgement was requested.
    pub expected_ack: Option<A>,
}

/// Steering of Roaming at the AUSF.
#[derive(Debug, Clone)]
pub struct SorAusf {
    kausf: Kausf,
    counter: Option<u16>,
}

/// Steering of Roaming at the UE.
#[derive(Debug, Clone)]
pub struct SorUe {
    kausf: Kausf,
    stored: u16,
}

/// UE Parameters Update at the AUSF.
#[derive(Debug, Clone)]
pub struct UpuAusf {
    kausf: Kausf,
    counter: Option<u16>,
}

/// UE Parameters Update at the UE.
#[derive(Debug, Clone)]
pub struct UpuUe {
    kausf: Kausf,
    stored: u16,
}

fn take(counter: &mut Option<u16>, what: &'static str) -> Result<u16, Error> {
    let c = counter.ok_or(Error::CounterExhausted(what))?;
    *counter = c.checked_add(1);
    Ok(c)
}

fn fresh(received: u16, stored: u16, what: &'static str) -> Result<(), Error> {
    if received > stored {
        Ok(())
    } else {
        Err(Error::NotFresh(what))
    }
}

impl SorAusf {
    /// For a freshly stored KAUSF: CounterSoR = 1.
    pub fn new(kausf: Kausf) -> Self {
        Self {
            kausf,
            counter: Some(1),
        }
    }

    /// The counter value the next MAC will use, or `None` once the service is suspended.
    pub fn next_counter(&self) -> Option<u16> {
        self.counter
    }

    /// A.17 for one SoR message: `header` is the SoR header, `data` the container octets beyond octet 22.
    pub fn protect(
        &mut self,
        header: &[u8],
        data: Option<&[u8]>,
        ack_requested: bool,
    ) -> Result<Protected<SorMacIausf, SorMacIue>, Error> {
        let counter = take(&mut self.counter, "CounterSoR")?;
        Ok(Protected {
            counter,
            mac: sor_mac_iausf(&self.kausf, header, counter, data),
            expected_ack: ack_requested.then(|| sor_mac_iue(&self.kausf, counter)),
        })
    }
}

impl SorUe {
    /// For a freshly stored KAUSF: CounterSoR = 0.
    pub fn new(kausf: Kausf) -> Self {
        Self { kausf, stored: 0 }
    }

    /// The stored CounterSoR.
    pub fn stored_counter(&self) -> u16 {
        self.stored
    }

    /// Step 12 of 6.14.2.1 / step 6 of 6.14.2.2: checks counter freshness and SoR-MAC-IAUSF; on success stores the counter and
    /// returns the SoR-MAC-IUE for the acknowledgement (sent only if the UDM asked for one).
    pub fn verify(
        &mut self,
        header: &[u8],
        data: Option<&[u8]>,
        counter: u16,
        received: &SorMacIausf,
    ) -> Result<SorMacIue, Error> {
        fresh(counter, self.stored, "CounterSoR")?;
        let expected = sor_mac_iausf(&self.kausf, header, counter, data);
        if !bool::from(expected.as_bytes().ct_eq(received.as_bytes())) {
            return Err(Error::ProtectionMacFailure("SoR-MAC-IAUSF"));
        }
        self.stored = counter;
        Ok(sor_mac_iue(&self.kausf, counter))
    }
}

impl UpuAusf {
    /// For a freshly stored KAUSF: CounterUPU = 1.
    pub fn new(kausf: Kausf) -> Self {
        Self {
            kausf,
            counter: Some(1),
        }
    }

    /// The counter value the next MAC will use, or `None` once the service is suspended.
    pub fn next_counter(&self) -> Option<u16> {
        self.counter
    }

    /// A.19 for one UE Parameters Update: `update_data` is the UE parameters update data (from octet 23 of the container).
    pub fn protect(
        &mut self,
        update_data: &[u8],
        ack_requested: bool,
    ) -> Result<Protected<UpuMacIausf, UpuMacIue>, Error> {
        let counter = take(&mut self.counter, "CounterUPU")?;
        Ok(Protected {
            counter,
            mac: upu_mac_iausf(&self.kausf, update_data, counter),
            expected_ack: ack_requested.then(|| upu_mac_iue(&self.kausf, counter)),
        })
    }
}

impl UpuUe {
    /// For a freshly stored KAUSF: CounterUPU = 0.
    pub fn new(kausf: Kausf) -> Self {
        Self { kausf, stored: 0 }
    }

    /// The stored CounterUPU.
    pub fn stored_counter(&self) -> u16 {
        self.stored
    }

    /// Step 6 of 6.15.2.1: checks counter freshness and UPU-MAC-IAUSF; on success stores the counter and returns the UPU-MAC-IUE.
    pub fn verify(
        &mut self,
        update_data: &[u8],
        counter: u16,
        received: &UpuMacIausf,
    ) -> Result<UpuMacIue, Error> {
        fresh(counter, self.stored, "CounterUPU")?;
        let expected = upu_mac_iausf(&self.kausf, update_data, counter);
        if !bool::from(expected.as_bytes().ct_eq(received.as_bytes())) {
            return Err(Error::ProtectionMacFailure("UPU-MAC-IAUSF"));
        }
        self.stored = counter;
        Ok(upu_mac_iue(&self.kausf, counter))
    }
}

/// The UDM's check of the UE's acknowledgement against the expected XMAC (SoR step 15, UPU step 9), in constant time.
#[must_use = "a false result means the acknowledgement MAC is wrong; ignoring it skips the check"]
pub fn ack_matches(expected: &[u8; 16], received: &[u8; 16]) -> bool {
    bool::from(expected.ct_eq(received))
}
