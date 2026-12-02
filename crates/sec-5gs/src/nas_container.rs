//! The NAS transparent containers of handover and their MAC (TS 33.501 6.9.2.3.3, 8.4, TS 24.501 4.4.2, 9.11.2.6, 9.11.2.7, 9.11.2.9).
//!
//! | container | direction of use | value part (octets after IEI and length) |
//! |---|---|---|
//! | [`IntraN1Container`] (9.11.2.6) | N1 → N1 handover, target AMF to UE | MAC (4) ‖ algorithms (1) ‖ KACF, TSC, ngKSI (1) ‖ SN (1) |
//! | [`S1ToN1Container`] (9.11.2.9) | EPS → 5GS handover, AMF to UE | MAC (4) ‖ algorithms (1) ‖ NCC, TSC, ngKSI (1) ‖ 2 spare octets |
//! | [`N1ToS1Container`] (9.11.2.7) | 5GS → EPS handover, AMF to UE | SN (1), no MAC |
//!
//! The 32-bit NAS MAC is computed by the selected NIA over "all octets of the value part starting from octet 7" (TS 24.501
//! 4.4.3.3, octet 7 being the algorithms octet) with KEY = KNASint, COUNT = 2³²−1, DIRECTION = 1 (downlink) and BEARER = the NAS
//! connection identifier for 3GPP access, 1 (TS 33.501 6.9.2.3.3). The value 2³²−1 is outside the normal NAS COUNT range and does
//! not change the NAS COUNT. Algorithm byte: ciphering algorithm in bits 5-8, integrity algorithm in bits 1-4 (TS 24.501 9.11.3.34);
//! key set identifier byte: ngKSI in bits 1-3, TSC in bit 4 (9.11.3.32); the IEI and length octets belong to the RRC container
//! (TS 38.331) and are not part of the values here.

use sec_ciphers::{CipherAlg, Direction, IntegrityAlg, Params, mac, verify_mac};

use crate::{Error, hierarchy::NAS_CONNECTION_3GPP, keys::KnasInt};

/// The COUNT that the container MAC uses: 2³²−1 (6.9.2.3.3).
pub const CONTAINER_MAC_COUNT: u32 = u32::MAX;

/// Native or mapped security context (the TSC bit of the NAS key set identifier).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySetType {
    /// Native 5G security context, TSC = 0.
    Native,
    /// Mapped security context from EPS, TSC = 1.
    Mapped,
}

/// The 5G NAS key set identifier ngKSI: a value 0..=6 and the type of security context (7 means "no key is available").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NgKsi {
    /// 0..=6.
    pub value: u8,
    /// Native or mapped.
    pub ty: KeySetType,
}

impl NgKsi {
    /// Validates the value (7 is "no key available" and cannot identify a context).
    pub fn new(value: u8, ty: KeySetType) -> Result<Self, Error> {
        if value > 6 {
            return Err(Error::InvalidParameter("ngKSI value must be 0..=6"));
        }
        Ok(Self { value, ty })
    }

    /// The 4 bits: TSC in bit 4, value in bits 1-3.
    pub fn bits(self) -> u8 {
        self.value | u8::from(self.ty == KeySetType::Mapped) << 3
    }

    /// From the 4 bits (bits 5-8 are ignored).
    pub fn from_bits(b: u8) -> Result<Self, Error> {
        Self::new(
            b & 7,
            if b & 8 != 0 {
                KeySetType::Mapped
            } else {
                KeySetType::Native
            },
        )
    }

    /// The same value as an EPS eKSI of the opposite generation: the mapped contexts of 8.6 keep the value and set the type to "mapped".
    pub fn mapped_from_eksi(eksi_value: u8) -> Result<Self, Error> {
        Self::new(eksi_value, KeySetType::Mapped)
    }
}

/// `COUNT = 2³²−1, BEARER = 1, DIRECTION = downlink`.
fn container_params() -> Params {
    Params {
        count: CONTAINER_MAC_COUNT,
        bearer: NAS_CONNECTION_3GPP,
        direction: Direction::Downlink,
    }
}

fn algs_octet(enc: CipherAlg, int: IntegrityAlg) -> u8 {
    enc.number() << 4 | int.number()
}

fn parse_algs(b: u8) -> Result<(CipherAlg, IntegrityAlg), Error> {
    Ok((
        CipherAlg::from_number(b >> 4)?,
        IntegrityAlg::from_number(b & 15)?,
    ))
}

fn compute(int: IntegrityAlg, key: &KnasInt, signed: &[u8]) -> Result<[u8; 4], Error> {
    Ok(mac(
        int,
        key.secret(),
        &container_params(),
        signed,
        signed.len() * 8,
    )?)
}

fn check(int: IntegrityAlg, key: &KnasInt, signed: &[u8], received: &[u8; 4]) -> Result<(), Error> {
    if verify_mac(
        int,
        key.secret(),
        &container_params(),
        signed,
        signed.len() * 8,
        received,
    )? {
        Ok(())
    } else {
        Err(Error::NasMacFailure)
    }
}

/// The Intra N1 mode NAS transparent container (TS 24.501 9.11.2.6): the target AMF's "security mode command" inside the handover
/// command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntraN1Container {
    /// NAS MAC over octets 7-9.
    pub mac: [u8; 4],
    /// Selected NAS ciphering algorithm.
    pub enc: CipherAlg,
    /// Selected NAS integrity algorithm.
    pub int: IntegrityAlg,
    /// K_AMF_change_flag: a new KAMF has been calculated by the network (horizontal derivation).
    pub key_amf_change: bool,
    /// The ngKSI the UE uses to find the current KAMF (and, with the flag set, the ngKSI of the new one: same value).
    pub ngksi: NgKsi,
    /// The 8 least significant bits of the downlink NAS COUNT at the target AMF.
    pub sn: u8,
}

impl IntraN1Container {
    /// Length of the value part: 4 + 1 + 1 + 1.
    pub const LEN: usize = 7;

    fn signed_part(&self) -> [u8; 3] {
        [
            algs_octet(self.enc, self.int),
            u8::from(self.key_amf_change) << 4 | self.ngksi.bits(),
            self.sn,
        ]
    }

    /// Builds the container and its MAC with `knas_int` (the key of the new or retained context).
    pub fn build(
        knas_int: &KnasInt,
        enc: CipherAlg,
        int: IntegrityAlg,
        key_amf_change: bool,
        ngksi: NgKsi,
        dl_nas_count: u32,
    ) -> Result<Self, Error> {
        let mut c = Self {
            mac: [0; 4],
            enc,
            int,
            key_amf_change,
            ngksi,
            sn: dl_nas_count as u8,
        };
        c.mac = compute(int, knas_int, &c.signed_part())?;
        Ok(c)
    }

    /// Checks the MAC with `knas_int`; the key must be the one derived for the algorithms in the container.
    pub fn verify(&self, knas_int: &KnasInt) -> Result<(), Error> {
        check(self.int, knas_int, &self.signed_part(), &self.mac)
    }

    /// The 7 octets of the value part.
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let s = self.signed_part();
        [
            self.mac[0],
            self.mac[1],
            self.mac[2],
            self.mac[3],
            s[0],
            s[1],
            s[2],
        ]
    }

    /// Parses the value part; trailing octets of a later release are not accepted here because the MAC covers all of them.
    pub fn parse(b: &[u8]) -> Result<Self, Error> {
        let b: &[u8; Self::LEN] = b
            .try_into()
            .map_err(|_| Error::Malformed("Intra N1 mode container value must be 7 octets"))?;
        let (enc, int) = parse_algs(b[4])?;
        Ok(Self {
            mac: [b[0], b[1], b[2], b[3]],
            enc,
            int,
            key_amf_change: b[5] & 0x10 != 0,
            ngksi: NgKsi::from_bits(b[5] & 0x0F)?,
            sn: b[6],
        })
    }
}

/// The S1 mode to N1 mode NAS transparent container (TS 24.501 9.11.2.9): the mapped context parameters for the UE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct S1ToN1Container {
    /// NAS MAC over octets 7-10.
    pub mac: [u8; 4],
    /// Selected 5G NAS ciphering algorithm.
    pub enc: CipherAlg,
    /// Selected 5G NAS integrity algorithm.
    pub int: IntegrityAlg,
    /// The NCC of the NH that the mapped KAMF' was derived from (3 bits).
    pub ncc: u8,
    /// The ngKSI of the mapped context: the eKSI value with type "mapped".
    pub ngksi: NgKsi,
}

impl S1ToN1Container {
    /// Length of the value part: 4 + 1 + 1 + 2 spare octets.
    pub const LEN: usize = 8;

    fn signed_part(&self) -> [u8; 4] {
        [
            algs_octet(self.enc, self.int),
            (self.ncc & 7) << 4 | self.ngksi.bits(),
            0,
            0,
        ]
    }

    /// Builds the container and its MAC with the mapped context's `knas_int`.
    pub fn build(
        knas_int: &KnasInt,
        enc: CipherAlg,
        int: IntegrityAlg,
        ncc: u8,
        ngksi: NgKsi,
    ) -> Result<Self, Error> {
        if ncc > 7 {
            return Err(Error::InvalidParameter("NCC must be 0..=7"));
        }
        let mut c = Self {
            mac: [0; 4],
            enc,
            int,
            ncc,
            ngksi,
        };
        c.mac = compute(int, knas_int, &c.signed_part())?;
        Ok(c)
    }

    /// Checks the MAC.
    pub fn verify(&self, knas_int: &KnasInt) -> Result<(), Error> {
        check(self.int, knas_int, &self.signed_part(), &self.mac)
    }

    /// The 8 octets of the value part (octets 9 and 10 are spare and zero).
    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let s = self.signed_part();
        [
            self.mac[0],
            self.mac[1],
            self.mac[2],
            self.mac[3],
            s[0],
            s[1],
            s[2],
            s[3],
        ]
    }

    /// Parses the value part. Octets 9 and 10 are ignored for the fields but covered by the MAC, as TS 24.501 4.4.3.3 requires, so
    /// they are kept verbatim by [`verify_bytes`](Self::verify_bytes).
    pub fn parse(b: &[u8]) -> Result<Self, Error> {
        if b.len() < Self::LEN {
            return Err(Error::Malformed(
                "S1 mode to N1 mode container value must be at least 8 octets",
            ));
        }
        let (enc, int) = parse_algs(b[4])?;
        Ok(Self {
            mac: [b[0], b[1], b[2], b[3]],
            enc,
            int,
            ncc: (b[5] >> 4) & 7,
            ngksi: NgKsi::from_bits(b[5] & 0x0F)?,
        })
    }

    /// Checks the MAC over the received octets from octet 7 on, whatever they are (a later release may use the spare octets).
    pub fn verify_bytes(received: &[u8], knas_int: &KnasInt) -> Result<(), Error> {
        let c = Self::parse(received)?;
        check(c.int, knas_int, &received[4..], &c.mac)
    }
}

/// The N1 mode to S1 mode NAS transparent container (TS 24.501 9.11.2.7): the 8 least significant bits of the downlink NAS COUNT
/// from which the UE reconstructs the count used for K'ASME (TS 33.501 8.3). It carries no MAC of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct N1ToS1Container {
    /// SN: the 8 least significant bits of the downlink NAS COUNT.
    pub sn: u8,
}

impl N1ToS1Container {
    /// From the downlink NAS COUNT that was used in the derivation.
    pub fn new(dl_nas_count: u32) -> Self {
        Self {
            sn: dl_nas_count as u8,
        }
    }

    /// The single octet.
    pub fn to_bytes(self) -> [u8; 1] {
        [self.sn]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::Kamf;

    fn int_key() -> KnasInt {
        Kamf::new([7; 32])
            .nas_keys(CipherAlg::Aes, IntegrityAlg::Aes)
            .int
    }

    #[test]
    fn ngksi_bits() {
        let k = NgKsi::new(5, KeySetType::Mapped).unwrap();
        assert_eq!(k.bits(), 0x0D);
        assert_eq!(NgKsi::from_bits(0x0D).unwrap(), k);
        assert_eq!(NgKsi::from_bits(0x05).unwrap().ty, KeySetType::Native);
        assert!(NgKsi::new(7, KeySetType::Native).is_err());
        assert!(NgKsi::from_bits(0x07).is_err());
    }

    #[test]
    fn intra_n1_layout_and_mac() {
        let c = IntraN1Container::build(
            &int_key(),
            CipherAlg::Aes,
            IntegrityAlg::Aes,
            true,
            NgKsi::new(2, KeySetType::Native).unwrap(),
            0x0102_03A5,
        )
        .unwrap();
        let b = c.to_bytes();
        // algorithms: NEA2 high nibble, NIA2 low nibble; KACF is bit 5; SN is the low octet of the DL COUNT
        assert_eq!(&b[4..], &[0x22, 0x12, 0xA5]);
        assert_eq!(IntraN1Container::parse(&b).unwrap(), c);
        c.verify(&int_key()).unwrap();
        // a flipped bit in any signed octet or in the MAC is caught
        for i in 0..7 {
            let mut t = b;
            t[i] ^= 0x01;
            if let Ok(p) = IntraN1Container::parse(&t) {
                // flipping the algorithm octet may select SNOW 3G or ZUC, which are not implemented: still an error
                assert!(p.verify(&int_key()).is_err(), "octet {i}");
            }
        }
        assert!(IntraN1Container::parse(&b[..6]).is_err());
    }

    #[test]
    fn s1_to_n1_layout_and_spare_octets_are_covered() {
        let c = S1ToN1Container::build(
            &int_key(),
            CipherAlg::Aes,
            IntegrityAlg::Aes,
            3,
            NgKsi::new(1, KeySetType::Mapped).unwrap(),
        )
        .unwrap();
        let b = c.to_bytes();
        assert_eq!(&b[4..], &[0x22, 0x39, 0x00, 0x00]);
        S1ToN1Container::verify_bytes(&b, &int_key()).unwrap();
        let mut later_release = b.to_vec();
        later_release[7] = 1; // a non-zero spare octet changes the MAC input
        assert_eq!(
            S1ToN1Container::verify_bytes(&later_release, &int_key()),
            Err(Error::NasMacFailure)
        );
        assert!(
            S1ToN1Container::build(
                &int_key(),
                CipherAlg::Aes,
                IntegrityAlg::Aes,
                8,
                NgKsi::new(0, KeySetType::Mapped).unwrap()
            )
            .is_err()
        );
    }

    #[test]
    fn null_integrity_gives_a_zero_mac_that_is_not_checked() {
        let c = IntraN1Container::build(
            &int_key(),
            CipherAlg::Null,
            IntegrityAlg::Null,
            false,
            NgKsi::new(0, KeySetType::Native).unwrap(),
            1,
        )
        .unwrap();
        assert_eq!(c.mac, [0; 4]);
        c.verify(&int_key()).unwrap();
    }

    #[test]
    fn n1_to_s1_is_the_low_octet() {
        assert_eq!(N1ToS1Container::new(0x0001_0203).to_bytes(), [0x03]);
    }
}
