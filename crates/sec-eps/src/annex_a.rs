//! The key derivation functions of TS 33.401 Annex A (FC 0x10-0x1F).
//!
//! Every function has a `*_input` constructor that builds the [`KdfInput`] (FC and parameters, so the exact string S can be
//! shown) and a typed derivation on top. Truncation and key choice are per clause; they are not generalised:
//!
//! | Clause | FC | Key | Parameters | Output |
//! |---|---|---|---|---|
//! | A.2 KASME | 0x10 | CK ‖ IK | SN id (3), SQN ⊕ AK (6) | 256 bits |
//! | A.3 KeNB | 0x11 | KASME | uplink NAS COUNT (4) | 256 bits |
//! | A.4 NH | 0x12 | KASME | SYNC-input (32) | 256 bits |
//! | A.5 KeNB* | 0x13 | NH or KeNB | PCI (2), EARFCN-DL (2 or 3) | 256 bits |
//! | A.7 algorithm key | 0x15 | KASME or KeNB | type distinguisher (1), algorithm identity (1) | 128 *least* significant bits |
//! | A.8 CK', IK' | 0x16 | KASME | downlink NAS COUNT (4) | CK' ‖ IK' |
//! | A.9 NAS-token | 0x17 | KASME | uplink NAS COUNT (4) | 256 bits (16 least significant bits used) |
//! | A.10 K'ASME | 0x18 | CK ‖ IK | NONCE_MME (4) | 256 bits |
//! | A.11 K'ASME | 0x19 | CK ‖ IK | NONCE_UE (4), NONCE_MME (4) | 256 bits |
//! | A.12 CKSRVCC, IKSRVCC | 0x1A | KASME / KASME_SRVCC | downlink NAS COUNT (4) | CK ‖ IK |
//! | A.13 CK', IK' | 0x1B | KASME | uplink NAS COUNT (4) | CK' ‖ IK' |
//! | A.15 S-KeNB | 0x1C | KeNB | SCG counter (2) | 256 bits |
//! | A.16 LWIP-PSK | 0x1E | KeNB | LWIP counter (2) | 256 bits |
//! | A.17 K_n (IOPS) | 0x1D | MK | f(n), IMSI | 256 bits |
//! | A.18 S-KWT | 0x1F | KeNB | WT counter (2) | 256 bits |
//!
//! "CK' ‖ IK'" outputs are split as CK = the first (most significant) 128 bits and IK = the last 128 bits (concatenation order
//! of the clause titles). The coding of the IMSI in A.17 is not specified in TS 33.401 (**verify** against the operator profile).

use sec_core::{
    KdfInput, Key256, Plmn,
    kdf::{be_u16, be_u32, least_significant},
};
use zeroize::Zeroizing;

use crate::{
    Error,
    keys::{
        Ck, Ik, IopsKn, Kasme, Kenb, KenbStar, KnasEnc, KnasInt, KrrcEnc, KrrcInt, KupEnc, KupInt,
        LwipPsk, NasToken, Nh, SKenb, SKwt,
    },
};

/// FC values of TS 33.401 Annex A.
pub mod fc {
    /// A.2 KASME.
    pub const KASME: u8 = 0x10;
    /// A.3 KeNB.
    pub const KENB: u8 = 0x11;
    /// A.4 NH.
    pub const NH: u8 = 0x12;
    /// A.5 KeNB*.
    pub const KENB_STAR: u8 = 0x13;
    /// A.7 algorithm key.
    pub const ALG_KEY: u8 = 0x15;
    /// A.8 CK', IK' at handover.
    pub const CK_IK_HANDOVER: u8 = 0x16;
    /// A.9 NAS token.
    pub const NAS_TOKEN: u8 = 0x17;
    /// A.10 K'ASME at handover to E-UTRAN.
    pub const KASME_MAPPED_HANDOVER: u8 = 0x18;
    /// A.11 K'ASME at idle mode mobility.
    pub const KASME_MAPPED_IDLE: u8 = 0x19;
    /// A.12 CKSRVCC, IKSRVCC.
    pub const CK_IK_SRVCC: u8 = 0x1A;
    /// A.13 CK', IK' at idle mobility.
    pub const CK_IK_IDLE: u8 = 0x1B;
    /// A.15 S-KeNB / S-KgNB.
    pub const S_KENB: u8 = 0x1C;
    /// A.17 K_n for IOPS.
    pub const IOPS_KN: u8 = 0x1D;
    /// A.16 LWIP-PSK.
    pub const LWIP_PSK: u8 = 0x1E;
    /// A.18 S-KWT.
    pub const S_KWT: u8 = 0x1F;
}

/// The key `CK ‖ IK` (256 bits) that is the HMAC key of A.2, A.10, A.11.
fn ck_ik(ck: &Ck, ik: &Ik) -> Zeroizing<[u8; 32]> {
    let mut k = Zeroizing::new([0u8; 32]);
    k[..16].copy_from_slice(ck.expose());
    k[16..].copy_from_slice(ik.expose());
    k
}

/// Splits a 256-bit output into `CK ‖ IK`.
fn split(out: &Key256) -> (Ck, Ik) {
    let o = out.expose();
    (
        Ck::new(o[..16].try_into().expect("16 octets")),
        Ik::new(o[16..].try_into().expect("16 octets")),
    )
}

// ---- A.2 -----------------------------------------------------------------------------------------------------------

/// A.2 input: `FC = 0x10, P0 = SN id (3 octets), P1 = SQN ⊕ AK (6 octets)`.
pub fn kasme_input(plmn: &Plmn, sqn_xor_ak: &[u8; 6]) -> KdfInput {
    KdfInput::new(
        fc::KASME,
        vec![plmn.sn_id().0.to_vec(), sqn_xor_ak.to_vec()],
    )
}

/// A.2: KASME from CK, IK, the serving network identity and `SQN ⊕ AK` (the first six octets of AUTN; equal to SQN if AK is not
/// used). Used by the HSS when it builds the EPS authentication vector and by the ME after a successful AKA.
pub fn kasme(ck: &Ck, ik: &Ik, plmn: &Plmn, sqn_xor_ak: &[u8; 6]) -> Kasme {
    Kasme::new(
        *kasme_input(plmn, sqn_xor_ak)
            .derive_fixed(&*ck_ik(ck, ik))
            .expose(),
    )
}

// ---- A.3 / A.4 / A.5 -----------------------------------------------------------------------------------------------

/// A.3 input: `FC = 0x11, P0 = uplink NAS COUNT (4 octets)`.
pub fn kenb_input(ul_nas_count: u32) -> KdfInput {
    KdfInput::new(fc::KENB, vec![be_u32(ul_nas_count).to_vec()])
}

/// A.3: KeNB from KASME and the uplink NAS COUNT. The COUNT is that of the NAS message that triggered the AS security
/// (clause 7.2.6.2), of the latest NAS Security Mode Complete (7.2.9.2), or `0xFFFF_FFFF` for a mapped context (9.2.2.2).
pub fn kenb(kasme: &Kasme, ul_nas_count: u32) -> Kenb {
    Kenb::new(
        *kenb_input(ul_nas_count)
            .derive_fixed(kasme.expose())
            .expose(),
    )
}

/// A.4 input: `FC = 0x12, P0 = SYNC-input (32 octets)`.
pub fn nh_input(sync_input: &[u8; 32]) -> KdfInput {
    KdfInput::new(fc::NH, vec![sync_input.to_vec()])
}

/// A.4: the first NH, from KASME and the newly derived KeNB (NCC = 1).
pub fn nh_initial(kasme: &Kasme, kenb: &Kenb) -> Nh {
    Nh::new(
        *nh_input(kenb.expose())
            .derive_fixed(kasme.expose())
            .expose(),
    )
}

/// A.4: every later NH, from KASME and the previous NH (the NH chain).
pub fn nh_next(kasme: &Kasme, previous: &Nh) -> Nh {
    Nh::new(
        *nh_input(previous.expose())
            .derive_fixed(kasme.expose())
            .expose(),
    )
}

/// A.5 input: `FC = 0x13, P0 = PCI (2), P1 = EARFCN-DL (2 octets, or 3 if it is above 65535)`.
///
/// The length of the EARFCN-DL parameter depends on its value for backward compatibility (the NOTE in A.5): `L1 = 0x0002` for
/// 0..=65535 and `0x0003` for 65536..=262143. Larger values are rejected.
pub fn kenb_star_input(pci: u16, earfcn_dl: u32) -> Result<KdfInput, Error> {
    let earfcn = match earfcn_dl {
        0..=0xFFFF => be_u16(earfcn_dl as u16).to_vec(),
        0x1_0000..=0x3_FFFF => be_u32(earfcn_dl)[1..].to_vec(),
        _ => return Err(Error::InvalidParameter("EARFCN-DL must be 0..=262143")),
    };
    Ok(KdfInput::new(
        fc::KENB_STAR,
        vec![be_u16(pci).to_vec(), earfcn],
    ))
}

/// A.5: KeNB* from the current KeNB (horizontal derivation) or from a fresh NH (vertical derivation), the target PCI and the
/// target EARFCN-DL.
pub fn kenb_star(base: &[u8; 32], pci: u16, earfcn_dl: u32) -> Result<KenbStar, Error> {
    Ok(KenbStar::new(
        *kenb_star_input(pci, earfcn_dl)?.derive_fixed(base).expose(),
    ))
}

// ---- A.7 -----------------------------------------------------------------------------------------------------------

/// The algorithm type distinguishers of Table A.7-1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlgType {
    /// NAS-enc-alg, 0x01.
    NasEnc,
    /// NAS-int-alg, 0x02.
    NasInt,
    /// RRC-enc-alg, 0x03.
    RrcEnc,
    /// RRC-int-alg, 0x04.
    RrcInt,
    /// UP-enc-alg, 0x05.
    UpEnc,
    /// UP-int-alg, 0x06.
    UpInt,
}

impl AlgType {
    /// The distinguisher value of Table A.7-1.
    pub fn value(self) -> u8 {
        match self {
            Self::NasEnc => 1,
            Self::NasInt => 2,
            Self::RrcEnc => 3,
            Self::RrcInt => 4,
            Self::UpEnc => 5,
            Self::UpInt => 6,
        }
    }

    /// The input key of the derivation: KASME for NAS keys, KeNB for RRC and UP keys.
    pub fn parent(self) -> &'static str {
        match self {
            Self::NasEnc | Self::NasInt => "KASME",
            _ => "KeNB",
        }
    }
}

/// A.7 input: `FC = 0x15, P0 = algorithm type distinguisher (1), P1 = algorithm identity (1)`.
///
/// The identity goes into the four least significant bits of the octet; the four most significant bits are zero, so only
/// 0..=15 is accepted.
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

/// A.7: a 128-bit algorithm key: the 128 least significant bits of the KDF output.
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

impl Kasme {
    /// A.7: KNASenc and KNASint for the selected algorithm numbers (EEA / EIA 0..=3).
    pub fn nas_keys(&self, enc: sec_ciphers::CipherAlg, int: sec_ciphers::IntegrityAlg) -> NasKeys {
        let k = |ty, id| alg_key(self.expose(), ty, id).expect("algorithm numbers are 0..=3");
        NasKeys {
            enc: KnasEnc::new(k(AlgType::NasEnc, enc.number())),
            int: KnasInt::new(k(AlgType::NasInt, int.number())),
        }
    }

    /// A.3 as a method: [`kenb`].
    pub fn kenb(&self, ul_nas_count: u32) -> Kenb {
        kenb(self, ul_nas_count)
    }

    /// The KeNB of a *mapped* context (clause 9.2.2.2): A.3 with the uplink NAS COUNT fixed to 2³²−1. The value is only used
    /// as derivation input; the real uplink NAS COUNT is not set to it.
    pub fn kenb_for_mapped_context(&self) -> Kenb {
        kenb(self, MAPPED_UL_NAS_COUNT)
    }
}

/// The uplink NAS COUNT value that clause 9.2.2.2 prescribes for the KeNB derivation from a mapped K'ASME (2³²−1).
pub const MAPPED_UL_NAS_COUNT: u32 = u32::MAX;

impl Kenb {
    /// A.7: KRRCenc, KRRCint, KUPenc and KUPint for the selected algorithm numbers.
    pub fn as_keys(&self, enc: sec_ciphers::CipherAlg, int: sec_ciphers::IntegrityAlg) -> AsKeys {
        let k = |ty, id| alg_key(self.expose(), ty, id).expect("algorithm numbers are 0..=3");
        AsKeys {
            rrc_enc: KrrcEnc::new(k(AlgType::RrcEnc, enc.number())),
            rrc_int: KrrcInt::new(k(AlgType::RrcInt, int.number())),
            up_enc: KupEnc::new(k(AlgType::UpEnc, enc.number())),
            up_int: KupInt::new(k(AlgType::UpInt, int.number())),
        }
    }
}

impl KenbStar {
    /// The target eNB uses the received KeNB* directly as its KeNB (clause 7.2.8.4.2).
    pub fn into_kenb(self) -> Kenb {
        Kenb::new(*self.expose())
    }
}

// ---- A.8 – A.13 ----------------------------------------------------------------------------------------------------

/// A.8 input: `FC = 0x16, P0 = NAS downlink COUNT (4)`.
pub fn ck_ik_handover_input(dl_nas_count: u32) -> KdfInput {
    KdfInput::new(fc::CK_IK_HANDOVER, vec![be_u32(dl_nas_count).to_vec()])
}

/// A.8: CK', IK' from KASME and the selected downlink NAS COUNT, for a handover from E-UTRAN to UTRAN/GERAN (clause 9.2.1).
pub fn ck_ik_handover(kasme: &Kasme, dl_nas_count: u32) -> (Ck, Ik) {
    split(&ck_ik_handover_input(dl_nas_count).derive_fixed(kasme.expose()))
}

/// A.9 input: `FC = 0x17, P0 = uplink NAS COUNT (4)`.
pub fn nas_token_input(ul_nas_count: u32) -> KdfInput {
    KdfInput::new(fc::NAS_TOKEN, vec![be_u32(ul_nas_count).to_vec()])
}

/// A.9: the NAS-token for RAU from E-UTRAN to UTRAN/GERAN; the UE sends [`NasToken::truncated`].
pub fn nas_token(kasme: &Kasme, ul_nas_count: u32) -> NasToken {
    NasToken::new(
        *nas_token_input(ul_nas_count)
            .derive_fixed(kasme.expose())
            .expose(),
    )
}

/// A.10 input: `FC = 0x18, P0 = NONCE_MME (4)`.
pub fn kasme_mapped_handover_input(nonce_mme: u32) -> KdfInput {
    KdfInput::new(fc::KASME_MAPPED_HANDOVER, vec![be_u32(nonce_mme).to_vec()])
}

/// A.10: the mapped K'ASME from CK ‖ IK and NONCE_MME (handover from UTRAN/GERAN to E-UTRAN).
pub fn kasme_mapped_handover(ck: &Ck, ik: &Ik, nonce_mme: u32) -> Kasme {
    Kasme::new(
        *kasme_mapped_handover_input(nonce_mme)
            .derive_fixed(&*ck_ik(ck, ik))
            .expose(),
    )
}

/// A.11 input: `FC = 0x19, P0 = NONCE_UE (4), P1 = NONCE_MME (4)`.
pub fn kasme_mapped_idle_input(nonce_ue: u32, nonce_mme: u32) -> KdfInput {
    KdfInput::new(
        fc::KASME_MAPPED_IDLE,
        vec![be_u32(nonce_ue).to_vec(), be_u32(nonce_mme).to_vec()],
    )
}

/// A.11: the mapped K'ASME from CK ‖ IK, NONCE_UE and NONCE_MME (idle mode mobility from UTRAN/GERAN to E-UTRAN).
pub fn kasme_mapped_idle(ck: &Ck, ik: &Ik, nonce_ue: u32, nonce_mme: u32) -> Kasme {
    Kasme::new(
        *kasme_mapped_idle_input(nonce_ue, nonce_mme)
            .derive_fixed(&*ck_ik(ck, ik))
            .expose(),
    )
}

/// A.12 input: `FC = 0x1A, P0 = NAS downlink COUNT (4)`.
pub fn ck_ik_srvcc_input(dl_nas_count: u32) -> KdfInput {
    KdfInput::new(fc::CK_IK_SRVCC, vec![be_u32(dl_nas_count).to_vec()])
}

/// A.12: CKSRVCC ‖ IKSRVCC from KASME (E-UTRAN to GERAN/UTRAN CS) or from KASME_SRVCC (5G to UTRAN CS, wrap that 256-bit key in
/// a [`Kasme`]).
pub fn ck_ik_srvcc(kasme: &Kasme, dl_nas_count: u32) -> (Ck, Ik) {
    split(&ck_ik_srvcc_input(dl_nas_count).derive_fixed(kasme.expose()))
}

/// A.13 input: `FC = 0x1B, P0 = NAS uplink COUNT (4)`.
pub fn ck_ik_idle_input(ul_nas_count: u32) -> KdfInput {
    KdfInput::new(fc::CK_IK_IDLE, vec![be_u32(ul_nas_count).to_vec()])
}

/// A.13: CK', IK' from KASME and the uplink NAS COUNT at idle mode mobility to GERAN/UTRAN.
pub fn ck_ik_idle(kasme: &Kasme, ul_nas_count: u32) -> (Ck, Ik) {
    split(&ck_ik_idle_input(ul_nas_count).derive_fixed(kasme.expose()))
}

// ---- A.15 – A.18 ---------------------------------------------------------------------------------------------------

/// A.15 input: `FC = 0x1C, P0 = SCG counter (2)`.
pub fn s_kenb_input(scg_counter: u16) -> KdfInput {
    KdfInput::new(fc::S_KENB, vec![be_u16(scg_counter).to_vec()])
}

/// A.15: S-KeNB (or S-KgNB) from the MeNB's KeNB and the SCG counter. For the algorithm keys of an SgNB use TS 33.501 A.8
/// (TS 33.401 A.19), see `sec-5gs`.
pub fn s_kenb(kenb: &Kenb, scg_counter: u16) -> SKenb {
    SKenb::new(
        *s_kenb_input(scg_counter)
            .derive_fixed(kenb.expose())
            .expose(),
    )
}

/// A.16 input: `FC = 0x1E, P0 = LWIP counter (2)`.
pub fn lwip_psk_input(counter: u16) -> KdfInput {
    KdfInput::new(fc::LWIP_PSK, vec![be_u16(counter).to_vec()])
}

/// A.16: LWIP-PSK from the eNB's KeNB and the LWIP counter.
pub fn lwip_psk(kenb: &Kenb, counter: u16) -> LwipPsk {
    LwipPsk::new(*lwip_psk_input(counter).derive_fixed(kenb.expose()).expose())
}

/// A.18 input: `FC = 0x1F, P0 = WT counter (2)`.
pub fn s_kwt_input(counter: u16) -> KdfInput {
    KdfInput::new(fc::S_KWT, vec![be_u16(counter).to_vec()])
}

/// A.18: S-KWT from the eNB's KeNB and the WT counter.
pub fn s_kwt(kenb: &Kenb, counter: u16) -> SKwt {
    SKwt::new(*s_kwt_input(counter).derive_fixed(kenb.expose()).expose())
}

// ---- A.17 ----------------------------------------------------------------------------------------------------------

/// A.17 input: `FC = 0x1D, P0 = f(n), P1 = IMSI`. `f(n)` is proprietary (Annex F gives `n ‖ m` as an example).
pub fn iops_kn_input(f_n: &[u8], imsi: &[u8]) -> KdfInput {
    KdfInput::new(fc::IOPS_KN, vec![f_n.to_vec(), imsi.to_vec()])
}

/// A.17: K_n from the IOPS master key MK. MK is the HMAC key as given (the specification does not state its length), `f(n)` and
/// the IMSI coding are operator specific (**verify**).
pub fn iops_kn(mk: &[u8], f_n: &[u8], imsi: &[u8]) -> Result<IopsKn, Error> {
    Ok(IopsKn::new(*iops_kn_input(f_n, imsi).derive(mk)?.expose()))
}
