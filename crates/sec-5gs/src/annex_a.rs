//! The key derivation functions of TS 33.501 Annex A (FC 0x69-0x79, 0x7B-0x7D, 0x83, 0x84).
//!
//! Every function has an `*_input` constructor returning the [`KdfInput`] (FC and parameters, so the exact string S can be
//! shown) and a typed derivation on top. Truncation rules differ per clause and are not generalised:
//!
//! | Clause | FC | Key | Parameters | Output |
//! |---|---|---|---|---|
//! | A.2 KAUSF (5G AKA) | 0x6A | CK ‖ IK | SNN, SQN ⊕ AK (6) | 256 bits |
//! | A.3 CK', IK' | 0x20 (TS 33.402 A.2) | CK ‖ IK | SNN as P0, SQN ⊕ AK (6) | CK' ‖ IK' |
//! | A.4 RES*, XRES* | 0x6B | CK ‖ IK | SNN, RAND (16), RES (4..16) | 128 *least* significant bits |
//! | A.5 HRES*, HXRES* | – (SHA-256) | – | `RAND ‖ RES*` | 128 *least* significant bits |
//! | A.6 KSEAF | 0x6C | KAUSF | SNN | 256 bits |
//! | A.7 KAMF | 0x6D | KSEAF | SUPI (string), ABBA | 256 bits |
//! | A.8 algorithm keys | 0x69 | KAMF or KgNB / KSN | type (1), identity (1) | 128 *least* significant bits |
//! | A.9 KgNB, KN3IWF, KTNGF, KTWIF, KWAGF | 0x6E | KAMF | uplink NAS COUNT (4), access type (1) | 256 bits |
//! | A.10 NH | 0x6F | KAMF | SYNC-input (32) | 256 bits |
//! | A.11 KNG-RAN* (gNB) | 0x70 | NH or KgNB | PCI (2), ARFCN-DL (3) | 256 bits |
//! | A.12 KNG-RAN* (ng-eNB) | 0x71 | NH or KgNB / KeNB | PCI (2), EARFCN-DL (3) | 256 bits |
//! | A.13 KAMF' | 0x72 | KAMF | DIRECTION (1), COUNT (4) | 256 bits |
//! | A.14 K'ASME from KAMF | 0x73 idle / 0x74 handover | KAMF | uplink / downlink NAS COUNT (4) | 256 bits |
//! | A.15 KAMF' from KASME | 0x75 idle / 0x76 handover | KASME | uplink NAS COUNT (4) / NH (32) | 256 bits |
//! | A.16 KSN | 0x79 | KgNB / KeNB | SN counter (2) | 256 bits |
//! | A.17 SoR-MAC-IAUSF | 0x77 | KAUSF | SoR header, CounterSoR (2), optional data | 128 least significant bits |
//! | A.18 SoR-MAC-IUE | 0x78 | KAUSF | 0x01, CounterSoR (2) | 128 least significant bits |
//! | A.19 UPU-MAC-IAUSF | 0x7B | KAUSF | UE parameters update data, CounterUPU (2) | 128 least significant bits |
//! | A.20 UPU-MAC-IUE | 0x7C | KAUSF | 0x01, CounterUPU (2) | 128 least significant bits |
//! | A.21 KASME_SRVCC | 0x7D | KAMF | downlink NAS COUNT (4) | 256 bits |
//! | A.22 KTIPSec, KTNAP, KFT | 0x84 | KTNGF or KTWIF | usage type (1) | 256 bits |
//! | A.23 KIAB | 0x83 | KgNB / S-KgNB / KSN | IAB-donor-CU IP, IAB-node DU IP | 256 bits |
//!
//! Uncertain points are marked **verify** in the item docs: the SUPI string coding (TS 23.003 not local), the exact coding of the IP
//! addresses of A.23, and the 16-bit width of the SoR and UPU counters (TS 24.501 shows 2 octets in the container).

use sec_ciphers::{CipherAlg, IntegrityAlg};
use sec_core::{
    KdfInput,
    kdf::{be_u16, be_u32, least_significant, sha256},
};
use sec_eps::annex_a::AlgType;
use zeroize::Zeroizing;

use crate::{
    Error, SnName,
    keys::{
        Ck, HresStar, Ik, Kamf, KasmeSrvcc, Kausf, Kft, Kgnb, Kiab, Kn3iwf, KnasEnc, KnasInt,
        KngRanStar, KrrcEnc, KrrcInt, Kseaf, Ksn, Ktipsec, Ktnap, Ktngf, Ktwif, KupEnc, KupInt,
        Kwagf, Nh, ResStar, SorMacIausf, SorMacIue, TrustedNon3gppKey, UpuMacIausf, UpuMacIue,
    },
    supi::Supi,
};

/// FC values of TS 33.501 Annex A.
pub mod fc {
    /// A.8 algorithm key.
    pub const ALG_KEY: u8 = 0x69;
    /// A.2 KAUSF.
    pub const KAUSF: u8 = 0x6A;
    /// A.4 RES*, XRES*.
    pub const RES_STAR: u8 = 0x6B;
    /// A.6 KSEAF.
    pub const KSEAF: u8 = 0x6C;
    /// A.7 KAMF.
    pub const KAMF: u8 = 0x6D;
    /// A.9 KgNB, KN3IWF, KTNGF, KTWIF, KWAGF.
    pub const KGNB: u8 = 0x6E;
    /// A.10 NH.
    pub const NH: u8 = 0x6F;
    /// A.11 KNG-RAN* for a target gNB.
    pub const KNG_RAN_STAR_GNB: u8 = 0x70;
    /// A.12 KNG-RAN* for a target ng-eNB.
    pub const KNG_RAN_STAR_NG_ENB: u8 = 0x71;
    /// A.13 KAMF'.
    pub const KAMF_PRIME: u8 = 0x72;
    /// A.14.1 K'ASME at idle mode mobility.
    pub const KASME_PRIME_IDLE: u8 = 0x73;
    /// A.14.2 K'ASME at handover.
    pub const KASME_PRIME_HANDOVER: u8 = 0x74;
    /// A.15.1 KAMF' at idle mode mobility.
    pub const KAMF_PRIME_IDLE: u8 = 0x75;
    /// A.15.2 KAMF' at handover.
    pub const KAMF_PRIME_HANDOVER: u8 = 0x76;
    /// A.17 SoR-MAC-IAUSF.
    pub const SOR_MAC_IAUSF: u8 = 0x77;
    /// A.18 SoR-MAC-IUE.
    pub const SOR_MAC_IUE: u8 = 0x78;
    /// A.16 KSN.
    pub const KSN: u8 = 0x79;
    /// A.19 UPU-MAC-IAUSF.
    pub const UPU_MAC_IAUSF: u8 = 0x7B;
    /// A.20 UPU-MAC-IUE.
    pub const UPU_MAC_IUE: u8 = 0x7C;
    /// A.21 KASME_SRVCC.
    pub const KASME_SRVCC: u8 = 0x7D;
    /// A.23 KIAB.
    pub const KIAB: u8 = 0x83;
    /// A.22 KTIPSec, KTNAP, KFT.
    pub const KTNAP: u8 = 0x84;
}

/// The key `CK ‖ IK` (256 bits).
fn ck_ik(ck: &Ck, ik: &Ik) -> Zeroizing<[u8; 32]> {
    let mut k = Zeroizing::new([0u8; 32]);
    k[..16].copy_from_slice(ck.expose());
    k[16..].copy_from_slice(ik.expose());
    k
}

/// 3 octets for ARFCN-DL / EARFCN-DL (A.11 and A.12 fix `L1 = 0x0003`).
fn freq3(value: u32) -> Result<Vec<u8>, Error> {
    if value > 0xFF_FFFF {
        return Err(Error::InvalidParameter(
            "frequency must fit the 3 octets of the parameter (0..=16777215)",
        ));
    }
    Ok(be_u32(value)[1..].to_vec())
}

// ---- A.2 – A.6 -----------------------------------------------------------------------------------------------------

/// A.2 input: `FC = 0x6A, P0 = serving network name (variable), P1 = SQN ⊕ AK (6)`.
pub fn kausf_input(snn: &SnName, sqn_xor_ak: &[u8; 6]) -> KdfInput {
    KdfInput::new(
        fc::KAUSF,
        vec![snn.as_bytes().to_vec(), sqn_xor_ak.to_vec()],
    )
}

/// A.2 (5G AKA only): KAUSF from CK, IK, the serving network name and `SQN ⊕ AK` (the first 6 octets of AUTN). For EAP-AKA' KAUSF
/// comes from the EMSK instead (step 8).
pub fn kausf(ck: &Ck, ik: &Ik, snn: &SnName, sqn_xor_ak: &[u8; 6]) -> Kausf {
    Kausf::new(
        *kausf_input(snn, sqn_xor_ak)
            .derive_fixed(&*ck_ik(ck, ik))
            .expose(),
    )
}

/// A.3: CK' and IK' for EAP-AKA' in 5G: TS 33.402 A.2 with the serving network name as the access network identity (P0).
pub fn ck_ik_prime(ck: &Ck, ik: &Ik, snn: &SnName, sqn_xor_ak: &[u8; 6]) -> (Ck, Ik) {
    sec_eps::non3gpp::ck_ik_prime(ck, ik, snn.as_bytes(), sqn_xor_ak)
}

/// A.4 input: `FC = 0x6B, P0 = SNN, P1 = RAND (16), P2 = RES or XRES (4..=16 octets)`.
pub fn res_star_input(snn: &SnName, rand: &[u8; 16], res: &[u8]) -> KdfInput {
    KdfInput::new(
        fc::RES_STAR,
        vec![snn.as_bytes().to_vec(), rand.to_vec(), res.to_vec()],
    )
}

/// A.4: RES* (in the UE, from RES) or XRES* (in the ARPF, from XRES): the 128 *least* significant bits of the KDF output.
/// RES must be 4 to 16 octets (its length is `L2`).
pub fn res_star(
    ck: &Ck,
    ik: &Ik,
    snn: &SnName,
    rand: &[u8; 16],
    res: &[u8],
) -> Result<ResStar, Error> {
    if !(4..=16).contains(&res.len()) {
        return Err(Error::InvalidParameter("RES must be 4 to 16 octets"));
    }
    let out = res_star_input(snn, rand, res).derive_fixed(&*ck_ik(ck, ik));
    Ok(ResStar(least_significant::<16>(&out)))
}

/// A.5: HRES* (in the SEAF, from RES*) or HXRES* (in the AUSF, from XRES*): the 128 *least* significant bits of
/// `SHA-256(RAND ‖ RES*)`. This is a plain hash, not the KDF.
pub fn hres_star(rand: &[u8; 16], res_star: &ResStar) -> HresStar {
    let mut s = [0u8; 32];
    s[..16].copy_from_slice(rand);
    s[16..].copy_from_slice(res_star.as_bytes());
    let h = sha256(&s);
    HresStar(core::array::from_fn(|i| h[16 + i]))
}

/// A.6 input: `FC = 0x6C, P0 = SNN`.
pub fn kseaf_input(snn: &SnName) -> KdfInput {
    KdfInput::new(fc::KSEAF, vec![snn.as_bytes().to_vec()])
}

/// A.6: KSEAF from KAUSF and the serving network name.
pub fn kseaf(kausf: &Kausf, snn: &SnName) -> Kseaf {
    Kseaf::new(*kseaf_input(snn).derive_fixed(kausf.expose()).expose())
}

// ---- A.7 -----------------------------------------------------------------------------------------------------------

/// The ABBA parameter (A.7.1): a variable-length value; `0x0000` is the initial set of security features.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Abba(pub Vec<u8>);

impl Default for Abba {
    /// `0x0000`: what the SEAF sets today.
    fn default() -> Self {
        Self(vec![0, 0])
    }
}

/// A.7 input: `FC = 0x6D, P0 = SUPI as string, P1 = ABBA`.
pub fn kamf_input(supi: &Supi, abba: &Abba) -> KdfInput {
    KdfInput::new(fc::KAMF, vec![supi.p0().to_vec(), abba.0.clone()])
}

/// A.7: KAMF from KSEAF, the SUPI and the ABBA parameter. The UE uses the ABBA the SEAF sent.
pub fn kamf(kseaf: &Kseaf, supi: &Supi, abba: &Abba) -> Kamf {
    Kamf::new(*kamf_input(supi, abba).derive_fixed(kseaf.expose()).expose())
}

// ---- A.8 -----------------------------------------------------------------------------------------------------------

/// A.8 input: `FC = 0x69, P0 = algorithm type distinguisher (1), P1 = algorithm identity (1)`. The type values are those of
/// Table A.8-1 (the same numbers as TS 33.401 Table A.7-1); the identity is 0..=15.
pub fn alg_key_input(ty: AlgType, alg_id: u8) -> Result<KdfInput, Error> {
    if alg_id > 0x0F {
        return Err(Error::InvalidParameter(
            "algorithm identity must fit 4 bits (0..=15)",
        ));
    }
    Ok(KdfInput::new(
        fc::ALG_KEY,
        vec![vec![ty.value()], vec![alg_id]],
    ))
}

/// A.8: a 128-bit algorithm key, the 128 least significant bits of the KDF output. `parent` is KAMF for NAS keys and KgNB / KSN
/// for RRC and UP keys (and the S-KgNB of TS 33.401 A.19).
pub fn alg_key(parent: &[u8; 32], ty: AlgType, alg_id: u8) -> Result<[u8; 16], Error> {
    let out = alg_key_input(ty, alg_id)?.derive_fixed(parent);
    Ok(least_significant::<16>(&out))
}

/// The two NAS keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NasKeys {
    /// KNASenc.
    pub enc: KnasEnc,
    /// KNASint.
    pub int: KnasInt,
}

/// The four AS keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsKeys {
    /// KRRCenc.
    pub rrc_enc: KrrcEnc,
    /// KRRCint.
    pub rrc_int: KrrcInt,
    /// KUPenc.
    pub up_enc: KupEnc,
    /// KUPint.
    pub up_int: KupInt,
}

fn as_keys_from(parent: &[u8; 32], enc: CipherAlg, int: IntegrityAlg) -> AsKeys {
    let k = |ty, id| alg_key(parent, ty, id).expect("algorithm numbers are 0..=3");
    AsKeys {
        rrc_enc: KrrcEnc::new(k(AlgType::RrcEnc, enc.number())),
        rrc_int: KrrcInt::new(k(AlgType::RrcInt, int.number())),
        up_enc: KupEnc::new(k(AlgType::UpEnc, enc.number())),
        up_int: KupInt::new(k(AlgType::UpInt, int.number())),
    }
}

impl Kamf {
    /// A.8: KNASenc and KNASint for the selected NEA / NIA numbers.
    pub fn nas_keys(&self, enc: CipherAlg, int: IntegrityAlg) -> NasKeys {
        let k = |ty, id| alg_key(self.expose(), ty, id).expect("algorithm numbers are 0..=3");
        NasKeys {
            enc: KnasEnc::new(k(AlgType::NasEnc, enc.number())),
            int: KnasInt::new(k(AlgType::NasInt, int.number())),
        }
    }

    /// The KgNB of a mapped or horizontally derived KAMF (6.9.2.3.3): A.9 with the uplink NAS COUNT fixed to 2³²−1.
    pub fn kgnb_for_new_context(&self) -> Kgnb {
        kgnb(self, NEW_CONTEXT_UL_NAS_COUNT)
    }
}

/// The uplink NAS COUNT value that 6.9.2.3.3 prescribes for the initial KgNB derivation from a horizontally derived KAMF (2³²−1).
pub const NEW_CONTEXT_UL_NAS_COUNT: u32 = u32::MAX;

impl Kgnb {
    /// A.8: KRRCenc, KRRCint, KUPenc and KUPint (the same derivation serves a KgNB taken into use after handover).
    pub fn as_keys(&self, enc: CipherAlg, int: IntegrityAlg) -> AsKeys {
        as_keys_from(self.expose(), enc, int)
    }
}

impl Ksn {
    /// A.8 with KSN as the input key (secondary node of dual connectivity).
    pub fn as_keys(&self, enc: CipherAlg, int: IntegrityAlg) -> AsKeys {
        as_keys_from(self.expose(), enc, int)
    }
}

impl KngRanStar {
    /// The target gNB / ng-eNB uses the received KNG-RAN* directly as KgNB / KeNB.
    pub fn into_kgnb(self) -> Kgnb {
        Kgnb::new(*self.expose())
    }
}

// ---- A.9 -----------------------------------------------------------------------------------------------------------

/// The access type distinguisher of Table A.9-1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessType {
    /// 3GPP access, 0x01 (KgNB).
    ThreeGpp,
    /// Non-3GPP access, 0x02 (KN3IWF, KTNGF, KTWIF, KWAGF).
    NonThreeGpp,
}

impl AccessType {
    /// The distinguisher value.
    pub fn value(self) -> u8 {
        match self {
            Self::ThreeGpp => 1,
            Self::NonThreeGpp => 2,
        }
    }
}

/// A.9 input: `FC = 0x6E, P0 = uplink NAS COUNT (4), P1 = access type distinguisher (1)`.
pub fn access_key_input(ul_nas_count: u32, access: AccessType) -> KdfInput {
    KdfInput::new(
        fc::KGNB,
        vec![be_u32(ul_nas_count).to_vec(), vec![access.value()]],
    )
}

fn access_key(kamf: &Kamf, ul_nas_count: u32, access: AccessType) -> [u8; 32] {
    *access_key_input(ul_nas_count, access)
        .derive_fixed(kamf.expose())
        .expose()
}

/// A.9: KgNB (access type 0x01) from KAMF and the uplink NAS COUNT of the 3GPP NAS connection.
pub fn kgnb(kamf: &Kamf, ul_nas_count: u32) -> Kgnb {
    Kgnb::new(access_key(kamf, ul_nas_count, AccessType::ThreeGpp))
}

/// A.9: KN3IWF (access type 0x02) with the uplink NAS COUNT of the non-3GPP NAS connection (connection id 0x02).
pub fn kn3iwf(kamf: &Kamf, ul_nas_count: u32) -> Kn3iwf {
    Kn3iwf::new(access_key(kamf, ul_nas_count, AccessType::NonThreeGpp))
}

/// A.9: KTNGF (access type 0x02).
pub fn ktngf(kamf: &Kamf, ul_nas_count: u32) -> Ktngf {
    Ktngf::new(access_key(kamf, ul_nas_count, AccessType::NonThreeGpp))
}

/// A.9: KTWIF (access type 0x02). N5CW devices have no NAS over non-3GPP access, so use [`ktwif_n5cw`].
pub fn ktwif(kamf: &Kamf, ul_nas_count: u32) -> Ktwif {
    Ktwif::new(access_key(kamf, ul_nas_count, AccessType::NonThreeGpp))
}

/// A.9: KTWIF for an N5CW device: the uplink NAS COUNT is 0 (clause 7A.2.4).
pub fn ktwif_n5cw(kamf: &Kamf) -> Ktwif {
    ktwif(kamf, 0)
}

/// A.9: KWAGF (access type 0x02).
pub fn kwagf(kamf: &Kamf, ul_nas_count: u32) -> Kwagf {
    Kwagf::new(access_key(kamf, ul_nas_count, AccessType::NonThreeGpp))
}

/// A.9: KWAGF for an AUN3 device: the uplink NAS COUNT is 0 (clause 7B.7.3).
pub fn kwagf_aun3(kamf: &Kamf) -> Kwagf {
    kwagf(kamf, 0)
}

// ---- A.10 – A.12 ---------------------------------------------------------------------------------------------------

/// A.10 input: `FC = 0x6F, P0 = SYNC-input (32)`.
pub fn nh_input(sync_input: &[u8; 32]) -> KdfInput {
    KdfInput::new(fc::NH, vec![sync_input.to_vec()])
}

/// A.10: the first NH, from KAMF and the newly derived KgNB (NCC = 1).
pub fn nh_initial(kamf: &Kamf, kgnb: &Kgnb) -> Nh {
    Nh::new(*nh_input(kgnb.expose()).derive_fixed(kamf.expose()).expose())
}

/// A.10: every later NH, from KAMF and the previous NH.
pub fn nh_next(kamf: &Kamf, previous: &Nh) -> Nh {
    Nh::new(
        *nh_input(previous.expose())
            .derive_fixed(kamf.expose())
            .expose(),
    )
}

/// The target of a handover or RRC_INACTIVE resume: the FC and the frequency kind differ (A.11 versus A.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RanTarget {
    /// A target gNB: FC 0x70, ARFCN-DL of the SSB of the target PCell.
    Gnb,
    /// A target ng-eNB: FC 0x71, EARFCN-DL.
    NgEnb,
}

/// A.11 / A.12 input: `FC = 0x70 / 0x71, P0 = PCI (2), P1 = ARFCN-DL or EARFCN-DL (3 octets, L1 = 0x0003)`.
///
/// Unlike TS 33.401 A.5 the frequency always has 3 octets.
pub fn kng_ran_star_input(target: RanTarget, pci: u16, freq_dl: u32) -> Result<KdfInput, Error> {
    let fc = match target {
        RanTarget::Gnb => fc::KNG_RAN_STAR_GNB,
        RanTarget::NgEnb => fc::KNG_RAN_STAR_NG_ENB,
    };
    Ok(KdfInput::new(
        fc,
        vec![be_u16(pci).to_vec(), freq3(freq_dl)?],
    ))
}

/// A.11 / A.12: KNG-RAN* from the fresh NH (vertical) or the current KgNB / KeNB (horizontal), the target PCI and its downlink
/// frequency.
pub fn kng_ran_star(
    base: &[u8; 32],
    target: RanTarget,
    pci: u16,
    freq_dl: u32,
) -> Result<KngRanStar, Error> {
    Ok(KngRanStar::new(
        *kng_ran_star_input(target, pci, freq_dl)?
            .derive_fixed(base)
            .expose(),
    ))
}

// ---- A.13 – A.16, A.21 ---------------------------------------------------------------------------------------------

/// The mobility procedure that selects DIRECTION and COUNT in A.13.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MobilityKind {
    /// Handover: DIRECTION 0x01 and the downlink NAS COUNT of the 3GPP access.
    Handover,
    /// Idle mode mobility (mobility registration update): DIRECTION 0x00 and the uplink NAS COUNT of the Registration Request.
    Idle,
}

/// A.13 input: `FC = 0x72, P0 = DIRECTION (1), P1 = COUNT (4)`.
pub fn kamf_prime_input(kind: MobilityKind, count: u32) -> KdfInput {
    let direction = match kind {
        MobilityKind::Handover => 1,
        MobilityKind::Idle => 0,
    };
    KdfInput::new(
        fc::KAMF_PRIME,
        vec![vec![direction], be_u32(count).to_vec()],
    )
}

/// A.13: KAMF' from KAMF for inter-AMF mobility. The target AMF uses it as its KAMF.
pub fn kamf_prime(kamf: &Kamf, kind: MobilityKind, count: u32) -> Kamf {
    Kamf::new(
        *kamf_prime_input(kind, count)
            .derive_fixed(kamf.expose())
            .expose(),
    )
}

/// A.14 input: `FC = 0x73 (idle) / 0x74 (handover), P0 = NAS uplink / downlink COUNT (4)`.
pub fn kasme_prime_input(kind: MobilityKind, count: u32) -> KdfInput {
    let fc = match kind {
        MobilityKind::Idle => fc::KASME_PRIME_IDLE,
        MobilityKind::Handover => fc::KASME_PRIME_HANDOVER,
    };
    KdfInput::new(fc, vec![be_u32(count).to_vec()])
}

/// A.14: K'ASME from KAMF for mapping a 5G context to EPS (uplink COUNT at idle mode mobility, downlink COUNT at handover).
pub fn kasme_prime(kamf: &Kamf, kind: MobilityKind, count: u32) -> sec_eps::keys::Kasme {
    sec_eps::keys::Kasme::new(
        *kasme_prime_input(kind, count)
            .derive_fixed(kamf.expose())
            .expose(),
    )
}

/// A.15.1 input: `FC = 0x75, P0 = NAS uplink COUNT of the TAU message included in the Registration Request (4)`.
pub fn kamf_from_kasme_idle_input(ul_nas_count: u32) -> KdfInput {
    KdfInput::new(fc::KAMF_PRIME_IDLE, vec![be_u32(ul_nas_count).to_vec()])
}

/// A.15.1: KAMF' from KASME at idle mode mobility from EPS to 5G.
pub fn kamf_from_kasme_idle(kasme: &sec_eps::keys::Kasme, ul_nas_count: u32) -> Kamf {
    Kamf::new(
        *kamf_from_kasme_idle_input(ul_nas_count)
            .derive_fixed(kasme.expose())
            .expose(),
    )
}

/// A.15.2 input: `FC = 0x76, P0 = NH value (32)`.
pub fn kamf_from_kasme_handover_input(nh: &[u8; 32]) -> KdfInput {
    KdfInput::new(fc::KAMF_PRIME_HANDOVER, vec![nh.to_vec()])
}

/// A.15.2: KAMF' from KASME at handover from EPS to 5G; `nh` is the NH value the MME has (TS 33.401 A.4).
pub fn kamf_from_kasme_handover(kasme: &sec_eps::keys::Kasme, nh: &sec_eps::keys::Nh) -> Kamf {
    Kamf::new(
        *kamf_from_kasme_handover_input(nh.expose())
            .derive_fixed(kasme.expose())
            .expose(),
    )
}

/// A.16 input: `FC = 0x79, P0 = SN counter (2)`.
pub fn ksn_input(sn_counter: u16) -> KdfInput {
    KdfInput::new(fc::KSN, vec![be_u16(sn_counter).to_vec()])
}

/// A.16: KSN from the master node's key (KgNB when the MN is a gNB) and the SN counter. The same input is used for dual
/// connectivity and SCPAC, so a counter value must never be reused with the same key.
pub fn ksn(master_key: &Kgnb, sn_counter: u16) -> Ksn {
    Ksn::new(
        *ksn_input(sn_counter)
            .derive_fixed(master_key.expose())
            .expose(),
    )
}

/// A.16 for an ng-eNB master node: KeNB (from TS 33.401 or a KgNB used as KeNB) as the input key.
pub fn ksn_from_kenb(master_key: &sec_eps::keys::Kenb, sn_counter: u16) -> Ksn {
    Ksn::new(
        *ksn_input(sn_counter)
            .derive_fixed(master_key.expose())
            .expose(),
    )
}

/// A.21 input: `FC = 0x7D, P0 = NAS downlink COUNT (4)`.
pub fn kasme_srvcc_input(dl_nas_count: u32) -> KdfInput {
    KdfInput::new(fc::KASME_SRVCC, vec![be_u32(dl_nas_count).to_vec()])
}

/// A.21: KASME_SRVCC from KAMF (SRVCC from 5G to UTRAN CS). Feed [`KasmeSrvcc::into_kasme`] to `sec_eps::annex_a::ck_ik_srvcc`.
pub fn kasme_srvcc(kamf: &Kamf, dl_nas_count: u32) -> KasmeSrvcc {
    KasmeSrvcc::new(
        *kasme_srvcc_input(dl_nas_count)
            .derive_fixed(kamf.expose())
            .expose(),
    )
}

impl KasmeSrvcc {
    /// The same 256 bits as a [`sec_eps::keys::Kasme`], the input type of TS 33.401 A.12 (which accepts KASME_SRVCC).
    pub fn into_kasme(self) -> sec_eps::keys::Kasme {
        sec_eps::keys::Kasme::new(*self.expose())
    }
}

// ---- A.17 – A.20 ---------------------------------------------------------------------------------------------------

/// A.17 input: `FC = 0x77, P0 = SoR header, P1 = CounterSoR (2), P2 = octets of the SoR transparent container beyond octet 22`.
/// P2 and its length are left out entirely when none of those parameters is present (`data` is `None`).
pub fn sor_mac_iausf_input(sor_header: &[u8], counter_sor: u16, data: Option<&[u8]>) -> KdfInput {
    let mut params = vec![sor_header.to_vec(), be_u16(counter_sor).to_vec()];
    if let Some(d) = data {
        params.push(d.to_vec());
    }
    KdfInput::new(fc::SOR_MAC_IAUSF, params)
}

/// A.17: SoR-MAC-IAUSF, the 128 least significant bits. The same function gives the UE the value to check. The 2-octet counter
/// width follows the SoR transparent container of TS 24.501 (octets 21-22).
pub fn sor_mac_iausf(
    kausf: &Kausf,
    sor_header: &[u8],
    counter_sor: u16,
    data: Option<&[u8]>,
) -> SorMacIausf {
    let out = sor_mac_iausf_input(sor_header, counter_sor, data).derive_fixed(kausf.expose());
    SorMacIausf(least_significant::<16>(&out))
}

/// A.18 input: `FC = 0x78, P0 = 0x01 (SoR acknowledgement), P1 = CounterSoR (2)`.
pub fn sor_mac_iue_input(counter_sor: u16) -> KdfInput {
    KdfInput::new(
        fc::SOR_MAC_IUE,
        vec![vec![0x01], be_u16(counter_sor).to_vec()],
    )
}

/// A.18: SoR-MAC-IUE (UE) / SoR-XMAC-IUE (UDM side), the 128 least significant bits.
pub fn sor_mac_iue(kausf: &Kausf, counter_sor: u16) -> SorMacIue {
    SorMacIue(least_significant::<16>(
        &sor_mac_iue_input(counter_sor).derive_fixed(kausf.expose()),
    ))
}

/// A.19 input: `FC = 0x7B, P0 = UE parameters update data (from octet 23 of the container), P1 = CounterUPU (2)`.
pub fn upu_mac_iausf_input(update_data: &[u8], counter_upu: u16) -> KdfInput {
    KdfInput::new(
        fc::UPU_MAC_IAUSF,
        vec![update_data.to_vec(), be_u16(counter_upu).to_vec()],
    )
}

/// A.19: UPU-MAC-IAUSF, the 128 least significant bits.
pub fn upu_mac_iausf(kausf: &Kausf, update_data: &[u8], counter_upu: u16) -> UpuMacIausf {
    UpuMacIausf(least_significant::<16>(
        &upu_mac_iausf_input(update_data, counter_upu).derive_fixed(kausf.expose()),
    ))
}

/// A.20 input: `FC = 0x7C, P0 = 0x01 (UPU acknowledgement), P1 = CounterUPU (2)`.
pub fn upu_mac_iue_input(counter_upu: u16) -> KdfInput {
    KdfInput::new(
        fc::UPU_MAC_IUE,
        vec![vec![0x01], be_u16(counter_upu).to_vec()],
    )
}

/// A.20: UPU-MAC-IUE (UE) / UPU-XMAC-IUE (UDM side), the 128 least significant bits.
pub fn upu_mac_iue(kausf: &Kausf, counter_upu: u16) -> UpuMacIue {
    UpuMacIue(least_significant::<16>(
        &upu_mac_iue_input(counter_upu).derive_fixed(kausf.expose()),
    ))
}

// ---- A.22, A.23 ----------------------------------------------------------------------------------------------------

/// The usage type distinguisher of Table A.22-1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsageType {
    /// IPSec, 0x01 (KTIPSec).
    IpSec,
    /// TNAP, 0x02 (KTNAP).
    Tnap,
    /// TNAP key refresh based on FT, 0x03 (KFT).
    TnapFt,
}

impl UsageType {
    /// The distinguisher value.
    pub fn value(self) -> u8 {
        match self {
            Self::IpSec => 1,
            Self::Tnap => 2,
            Self::TnapFt => 3,
        }
    }
}

/// A.22 input: `FC = 0x84, P0 = usage type distinguisher (1)`.
pub fn tnap_key_input(usage: UsageType) -> KdfInput {
    KdfInput::new(fc::KTNAP, vec![vec![usage.value()]])
}

fn tnap_key(parent: &impl TrustedNon3gppKey, usage: UsageType) -> [u8; 32] {
    *tnap_key_input(usage)
        .derive_fixed(parent.key_bytes())
        .expose()
}

/// A.22: KTIPSec from KTNGF (usage 0x01).
pub fn ktipsec(ktngf: &Ktngf) -> Ktipsec {
    Ktipsec::new(tnap_key(ktngf, UsageType::IpSec))
}

/// A.22: KTNAP from KTNGF or KTWIF (usage 0x02); it is the IEEE 802.11 PMK.
pub fn ktnap(parent: &impl TrustedNon3gppKey) -> Ktnap {
    Ktnap::new(tnap_key(parent, UsageType::Tnap))
}

/// A.22: KFT from KTNGF or KTWIF (usage 0x03).
pub fn kft(parent: &impl TrustedNon3gppKey) -> Kft {
    Kft::new(tnap_key(parent, UsageType::TnapFt))
}

/// A.23 input: `FC = 0x83, P0 = IAB-donor-CU IP address, P1 = IAB-node DU IP address`. The addresses are their raw octets (4 for
/// IPv4, 16 for IPv6; **verify**: the clause does not state the coding). For CP-UP separation P0 is the CU-CP or CU-UP address.
pub fn kiab_input(donor_cu_ip: &[u8], node_du_ip: &[u8]) -> KdfInput {
    KdfInput::new(fc::KIAB, vec![donor_cu_ip.to_vec(), node_du_ip.to_vec()])
}

/// A.23: KIAB from KgNB, S-KgNB or KSN (all 256-bit); the whole 256-bit output is used.
pub fn kiab(key: &[u8; 32], donor_cu_ip: &[u8], node_du_ip: &[u8]) -> Kiab {
    Kiab::new(
        *kiab_input(donor_cu_ip, node_du_ip)
            .derive_fixed(key)
            .expose(),
    )
}
