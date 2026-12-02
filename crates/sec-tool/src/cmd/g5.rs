//! `onwai-sec 5g …`: the 5G key derivations of TS 33.501 Annex A. `--explain` prints FC, the parameters, S and the HMAC key.

use clap::{Args, Subcommand, ValueEnum};
use sec_5gs::{
    SnName,
    annex_a::{self as a, Abba, AccessType, MobilityKind, RanTarget, UsageType},
    keys::{Ck, Ik, Kamf, Kausf, Kgnb, Kseaf, Ktngf, Ktwif, ResStar},
    supi::Supi,
};
use sec_core::{Autn, KdfInput, hex};
use sec_eps::annex_a::AlgType;

use super::eps::{cipher_alg, count, h, int_alg, plmn, trace};
use crate::out::Report;
use sec_aka::autn::parse_autn;

/// The 5G key derivations (TS 33.501 Annex A).
#[derive(Debug, Subcommand)]
pub enum G5Command {
    /// A.2: KAUSF from CK, IK, the serving network name and SQN ⊕ AK (5G AKA).
    Kausf(KausfArgs),
    /// A.3: CK', IK' (EAP-AKA'): TS 33.402 A.2 with the serving network name as P0.
    CkIkPrime(KausfArgs),
    /// A.4: RES* (UE) or XRES* (ARPF) from CK, IK, SNN, RAND and RES / XRES.
    ResStar(ResStarArgs),
    /// A.5: HRES* / HXRES* = SHA-256(RAND ‖ RES*), 128 least significant bits.
    HresStar(HresStarArgs),
    /// A.6: KSEAF from KAUSF and the serving network name.
    Kseaf(KseafArgs),
    /// A.7: KAMF from KSEAF, the SUPI and the ABBA parameter.
    Kamf(KamfArgs),
    /// A.8: one algorithm key (type distinguisher and algorithm identity explicit).
    AlgKey(AlgKeyArgs),
    /// A.8: KNASenc and KNASint from KAMF.
    NasKeys(NasKeysArgs),
    /// A.8: KRRCenc, KRRCint, KUPenc, KUPint from KgNB (or KSN).
    AsKeys(AsKeysArgs),
    /// A.9: KgNB, KN3IWF, KTNGF, KTWIF or KWAGF from KAMF and the uplink NAS COUNT.
    AccessKey(AccessKeyArgs),
    /// A.10: NH from KAMF and SYNC-input.
    Nh(NhArgs),
    /// A.11 / A.12: KNG-RAN* for a target gNB or ng-eNB.
    KngRanStar(KngRanStarArgs),
    /// A.13 / A.14: KAMF' or K'ASME from KAMF for mobility.
    KamfPrime(KamfPrimeArgs),
    /// A.15: KAMF' from KASME (EPS to 5G).
    KamfFromKasme(KamfFromKasmeArgs),
    /// A.16: KSN from the master node key and the SN counter.
    Ksn(KsnArgs),
    /// A.21: KASME_SRVCC from KAMF.
    KasmeSrvcc(KasmeSrvccArgs),
    /// A.17: SoR-MAC-IAUSF.
    SorMacIausf(SorArgs),
    /// A.18: SoR-MAC-IUE / SoR-XMAC-IUE.
    SorMacIue(CounterMacArgs),
    /// A.19: UPU-MAC-IAUSF.
    UpuMacIausf(UpuArgs),
    /// A.20: UPU-MAC-IUE / UPU-XMAC-IUE.
    UpuMacIue(CounterMacArgs),
    /// A.22: KTIPSec, KTNAP or KFT from KTNGF / KTWIF.
    TnapKey(TnapKeyArgs),
    /// A.23: KIAB from KgNB / S-KgNB / KSN and the two IP addresses.
    Kiab(KiabArgs),
}

/// The serving network name: from `--snn` (verbatim) or built from `--plmn`.
#[derive(Debug, Args)]
pub struct SnnArgs {
    /// The serving network name as text (used verbatim; see `--plmn` for the standard form).
    #[arg(long, conflicts_with = "plmn")]
    snn: Option<String>,
    /// Build the SNN `5G:mncNNN.mccNNN.3gppnetwork.org` from MCC+MNC, for example 00101.
    #[arg(long)]
    plmn: Option<String>,
}

impl SnnArgs {
    fn get(&self) -> Result<SnName, String> {
        match (&self.snn, &self.plmn) {
            (Some(s), None) => Ok(SnName::from_raw(s)),
            (None, Some(p)) => Ok(SnName::from_plmn(&plmn(p)?)),
            _ => Err("give --snn <text> or --plmn <MCC+MNC>".into()),
        }
    }
}

#[derive(Debug, Args)]
pub struct KausfArgs {
    /// CK, 16 octets hex.
    #[arg(long)]
    ck: String,
    /// IK, 16 octets hex.
    #[arg(long)]
    ik: String,
    #[command(flatten)]
    snn: SnnArgs,
    /// SQN ⊕ AK, 6 octets hex.
    #[arg(long, conflicts_with = "autn", required_unless_present = "autn")]
    sqn_xor_ak: Option<String>,
    /// AUTN, 16 octets hex: SQN ⊕ AK is taken from it.
    #[arg(long)]
    autn: Option<String>,
}

#[derive(Debug, Args)]
pub struct ResStarArgs {
    /// CK, 16 octets hex.
    #[arg(long)]
    ck: String,
    /// IK, 16 octets hex.
    #[arg(long)]
    ik: String,
    #[command(flatten)]
    snn: SnnArgs,
    /// RAND, 16 octets hex.
    #[arg(long)]
    rand: String,
    /// RES (UE) or XRES (ARPF), 4 to 16 octets hex.
    #[arg(long)]
    res: String,
}

#[derive(Debug, Args)]
pub struct HresStarArgs {
    /// RAND, 16 octets hex.
    #[arg(long)]
    rand: String,
    /// RES* or XRES*, 16 octets hex.
    #[arg(long)]
    res_star: String,
}

#[derive(Debug, Args)]
pub struct KseafArgs {
    /// KAUSF, 32 octets hex.
    #[arg(long)]
    kausf: String,
    #[command(flatten)]
    snn: SnnArgs,
}

#[derive(Debug, Args)]
pub struct KamfArgs {
    /// KSEAF, 32 octets hex.
    #[arg(long)]
    kseaf: String,
    /// SUPI: IMSI digits, or a NAI (user@realm).
    #[arg(long)]
    supi: String,
    /// ABBA parameter, hex (the SEAF sets 0000).
    #[arg(long, default_value = "0000")]
    abba: String,
}

/// The algorithm type distinguisher of Table A.8-1.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum TypeArg {
    NasEnc,
    NasInt,
    RrcEnc,
    RrcInt,
    UpEnc,
    UpInt,
}

#[derive(Debug, Args)]
pub struct AlgKeyArgs {
    /// KAMF (NAS keys) or KgNB / KSN (RRC and UP keys), 32 octets hex.
    #[arg(long)]
    key: String,
    /// Algorithm type distinguisher.
    #[arg(long = "type", value_enum)]
    ty: TypeArg,
    /// Algorithm identity 0..=15 (NEA / NIA number).
    #[arg(long)]
    alg: u8,
}

#[derive(Debug, Args)]
pub struct NasKeysArgs {
    /// KAMF, 32 octets hex.
    #[arg(long)]
    kamf: String,
    /// Ciphering algorithm: 0-3 or nea0..nea3.
    #[arg(long)]
    enc: String,
    /// Integrity algorithm: 0-3 or nia0..nia3.
    #[arg(long)]
    int: String,
}

#[derive(Debug, Args)]
pub struct AsKeysArgs {
    /// KgNB (or KSN), 32 octets hex.
    #[arg(long)]
    kgnb: String,
    /// Ciphering algorithm: 0-3 or nea0..nea3.
    #[arg(long)]
    enc: String,
    /// Integrity algorithm: 0-3 or nia0..nia3.
    #[arg(long)]
    int: String,
}

/// Which A.9 key.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum AccessKind {
    /// KgNB, access type 0x01.
    Kgnb,
    /// KN3IWF, access type 0x02.
    Kn3iwf,
    /// KTNGF, access type 0x02.
    Ktngf,
    /// KTWIF, access type 0x02.
    Ktwif,
    /// KWAGF, access type 0x02.
    Kwagf,
}

#[derive(Debug, Args)]
pub struct AccessKeyArgs {
    /// Which key (they differ only by name, except KgNB which uses access type 0x01).
    #[arg(long, value_enum)]
    kind: AccessKind,
    /// KAMF, 32 octets hex.
    #[arg(long)]
    kamf: String,
    /// Uplink NAS COUNT, decimal or 0x hex (0 for N5CW KTWIF and AUN3 KWAGF, 0xFFFFFFFF for a new context).
    #[arg(long)]
    ul_count: String,
}

#[derive(Debug, Args)]
pub struct NhArgs {
    /// KAMF, 32 octets hex.
    #[arg(long)]
    kamf: String,
    /// SYNC-input: the newly derived KgNB for the first NH, the previous NH afterwards, 32 octets hex.
    #[arg(long)]
    sync: String,
}

/// The handover target.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum TargetArg {
    /// A.11, FC 0x70, ARFCN-DL.
    Gnb,
    /// A.12, FC 0x71, EARFCN-DL.
    NgEnb,
}

#[derive(Debug, Args)]
pub struct KngRanStarArgs {
    /// The NH (vertical) or the current KgNB / KeNB (horizontal), 32 octets hex.
    #[arg(long)]
    key: String,
    /// Target kind.
    #[arg(long, value_enum)]
    target: TargetArg,
    /// Target physical cell identity.
    #[arg(long)]
    pci: u16,
    /// ARFCN-DL (gNB) or EARFCN-DL (ng-eNB); always 3 octets in the string.
    #[arg(long)]
    freq: u32,
}

/// The mobility procedure.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum KindArg {
    /// Handover (downlink NAS COUNT).
    Handover,
    /// Idle mode mobility (uplink NAS COUNT).
    Idle,
}

impl From<KindArg> for MobilityKind {
    fn from(k: KindArg) -> Self {
        match k {
            KindArg::Handover => Self::Handover,
            KindArg::Idle => Self::Idle,
        }
    }
}

#[derive(Debug, Args)]
pub struct KamfPrimeArgs {
    /// Derive KAMF' (A.13, FC 0x72) or K'ASME for EPS (A.14, FC 0x73 / 0x74).
    #[arg(long, value_enum, default_value = "kamf")]
    to: PrimeTarget,
    /// Procedure.
    #[arg(long, value_enum)]
    kind: KindArg,
    /// KAMF, 32 octets hex.
    #[arg(long)]
    kamf: String,
    /// The NAS COUNT (downlink for handover, uplink for idle), decimal or 0x hex.
    #[arg(long)]
    count: String,
}

/// What KAMF is mapped to.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum PrimeTarget {
    /// KAMF' for the target AMF.
    Kamf,
    /// K'ASME for EPS.
    Kasme,
}

#[derive(Debug, Args)]
pub struct KamfFromKasmeArgs {
    /// KASME, 32 octets hex.
    #[arg(long)]
    kasme: String,
    /// Procedure.
    #[arg(long, value_enum)]
    kind: KindArg,
    /// Idle: the uplink NAS COUNT of the TAU message in the Registration Request.
    #[arg(long, required_if_eq("kind", "idle"), conflicts_with = "nh")]
    ul_count: Option<String>,
    /// Handover: the NH value, 32 octets hex.
    #[arg(long, required_if_eq("kind", "handover"))]
    nh: Option<String>,
}

#[derive(Debug, Args)]
pub struct KsnArgs {
    /// KgNB (MN is a gNB) or KeNB (MN is an ng-eNB), 32 octets hex.
    #[arg(long)]
    key: String,
    /// SN counter (16 bits).
    #[arg(long)]
    counter: u16,
}

#[derive(Debug, Args)]
pub struct KasmeSrvccArgs {
    /// KAMF, 32 octets hex.
    #[arg(long)]
    kamf: String,
    /// Downlink NAS COUNT, decimal or 0x hex.
    #[arg(long)]
    dl_count: String,
}

#[derive(Debug, Args)]
pub struct SorArgs {
    /// KAUSF, 32 octets hex.
    #[arg(long)]
    kausf: String,
    /// SoR header (octet 4 of the container), hex.
    #[arg(long)]
    header: String,
    /// CounterSoR (16 bits).
    #[arg(long)]
    counter: u16,
    /// The octets of the SoR transparent container beyond octet 22, hex (leave out if none).
    #[arg(long)]
    data: Option<String>,
}

#[derive(Debug, Args)]
pub struct UpuArgs {
    /// KAUSF, 32 octets hex.
    #[arg(long)]
    kausf: String,
    /// UE parameters update data (container octets from 23), hex.
    #[arg(long)]
    data: String,
    /// CounterUPU (16 bits).
    #[arg(long)]
    counter: u16,
}

#[derive(Debug, Args)]
pub struct CounterMacArgs {
    /// KAUSF, 32 octets hex.
    #[arg(long)]
    kausf: String,
    /// CounterSoR / CounterUPU (16 bits).
    #[arg(long)]
    counter: u16,
}

/// Usage type distinguisher of Table A.22-1.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum UsageArg {
    /// KTIPSec, 0x01.
    Ipsec,
    /// KTNAP (802.11 PMK), 0x02.
    Tnap,
    /// KFT, 0x03.
    Ft,
}

#[derive(Debug, Args)]
pub struct TnapKeyArgs {
    /// Which key.
    #[arg(long, value_enum)]
    usage: UsageArg,
    /// KTNGF or KTWIF, 32 octets hex.
    #[arg(long)]
    parent: String,
}

#[derive(Debug, Args)]
pub struct KiabArgs {
    /// KgNB, S-KgNB or KSN, 32 octets hex.
    #[arg(long)]
    key: String,
    /// IAB-donor-CU (or CU-CP / CU-UP) IP address: dotted IPv4, IPv6 text, or raw hex octets.
    #[arg(long)]
    cu_ip: String,
    /// IAB-node DU IP address (same forms).
    #[arg(long)]
    du_ip: String,
}

fn ip_octets(text: &str, flag: &str) -> Result<Vec<u8>, String> {
    match text.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v)) => Ok(v.octets().to_vec()),
        Ok(std::net::IpAddr::V6(v)) => Ok(v.octets().to_vec()),
        Err(_) => {
            hex::decode(text).map_err(|e| format!("{flag}: not an IP address and not hex: {e}"))
        }
    }
}

fn sqn_xor_ak(sx: &Option<String>, autn: &Option<String>) -> Result<[u8; 6], String> {
    match (sx, autn) {
        (Some(s), _) => h::<6>(s, "SQN xor AK", "--sqn-xor-ak"),
        (None, Some(au)) => {
            Ok(parse_autn(&Autn::from_hex(au).map_err(|e| format!("--autn: {e}"))?).sqn_xor_ak)
        }
        (None, None) => Err("give --sqn-xor-ak or --autn".into()),
    }
}

fn ck_ik_key(ck: &Ck, ik: &Ik) -> Vec<u8> {
    let mut k = ck.expose().to_vec();
    k.extend_from_slice(ik.expose());
    k
}

fn type_of(t: TypeArg) -> AlgType {
    match t {
        TypeArg::NasEnc => AlgType::NasEnc,
        TypeArg::NasInt => AlgType::NasInt,
        TypeArg::RrcEnc => AlgType::RrcEnc,
        TypeArg::RrcInt => AlgType::RrcInt,
        TypeArg::UpEnc => AlgType::UpEnc,
        TypeArg::UpInt => AlgType::UpInt,
    }
}

fn simple(
    title: &str,
    name: &str,
    out: String,
    input: &KdfInput,
    key: &[u8],
    explain: bool,
) -> Result<Report, String> {
    let mut r = Report::new(title);
    r.field(name, out);
    trace(&mut r, input, key, explain)?;
    Ok(r)
}

pub fn run(c: &G5Command, explain: bool) -> Result<Report, String> {
    match c {
        G5Command::Kausf(x) => {
            let (ck, ik) = (
                Ck::new(h(&x.ck, "CK", "--ck")?),
                Ik::new(h(&x.ik, "IK", "--ik")?),
            );
            let n = x.snn.get()?;
            let sx = sqn_xor_ak(&x.sqn_xor_ak, &x.autn)?;
            let mut r = Report::new("KAUSF, 5G AKA (TS 33.501 A.2, FC 0x6A)");
            r.field("SNN", n.as_str());
            r.field("KAUSF", a::kausf(&ck, &ik, &n, &sx).to_hex());
            trace(
                &mut r,
                &a::kausf_input(&n, &sx),
                &ck_ik_key(&ck, &ik),
                explain,
            )?;
            Ok(r)
        }
        G5Command::CkIkPrime(x) => {
            let (ck, ik) = (
                Ck::new(h(&x.ck, "CK", "--ck")?),
                Ik::new(h(&x.ik, "IK", "--ik")?),
            );
            let n = x.snn.get()?;
            let sx = sqn_xor_ak(&x.sqn_xor_ak, &x.autn)?;
            let (c1, i1) = a::ck_ik_prime(&ck, &ik, &n, &sx);
            let mut r =
                Report::new("CK', IK' for EAP-AKA' (TS 33.501 A.3 = TS 33.402 A.2, FC 0x20)");
            r.field("SNN", n.as_str());
            r.field("CK'", c1.to_hex());
            r.field("IK'", i1.to_hex());
            trace(
                &mut r,
                &sec_eps::non3gpp::ck_ik_prime_input(n.as_bytes(), &sx),
                &ck_ik_key(&ck, &ik),
                explain,
            )?;
            Ok(r)
        }
        G5Command::ResStar(x) => {
            let (ck, ik) = (
                Ck::new(h(&x.ck, "CK", "--ck")?),
                Ik::new(h(&x.ik, "IK", "--ik")?),
            );
            let n = x.snn.get()?;
            let rand = h::<16>(&x.rand, "RAND", "--rand")?;
            let res = hex::decode(&x.res).map_err(|e| format!("--res: {e}"))?;
            let out = a::res_star(&ck, &ik, &n, &rand, &res).map_err(|e| e.to_string())?;
            let mut r = Report::new("RES* / XRES* (TS 33.501 A.4, FC 0x6B)");
            r.field("RES*", out.to_hex());
            r.field("note", "the 128 least significant bits of the KDF output");
            trace(
                &mut r,
                &a::res_star_input(&n, &rand, &res),
                &ck_ik_key(&ck, &ik),
                explain,
            )?;
            Ok(r)
        }
        G5Command::HresStar(x) => {
            let rand = h::<16>(&x.rand, "RAND", "--rand")?;
            let rs = ResStar(h::<16>(&x.res_star, "RES*", "--res-star")?);
            let mut r = Report::new("HRES* / HXRES* (TS 33.501 A.5, SHA-256)");
            r.field("HRES*", a::hres_star(&rand, &rs).to_hex());
            if explain {
                r.field(
                    "SHA-256 input",
                    format!("{}{}", hex::encode(&rand), rs.to_hex()),
                );
            }
            Ok(r)
        }
        G5Command::Kseaf(x) => {
            let (k, n) = (Kausf::new(h(&x.kausf, "KAUSF", "--kausf")?), x.snn.get()?);
            simple(
                "KSEAF (TS 33.501 A.6, FC 0x6C)",
                "KSEAF",
                a::kseaf(&k, &n).to_hex(),
                &a::kseaf_input(&n),
                k.expose(),
                explain,
            )
        }
        G5Command::Kamf(x) => {
            let k = Kseaf::new(h(&x.kseaf, "KSEAF", "--kseaf")?);
            let supi = Supi::parse(&x.supi).map_err(|e| format!("--supi: {e}"))?;
            let abba = Abba(hex::decode(&x.abba).map_err(|e| format!("--abba: {e}"))?);
            simple(
                "KAMF (TS 33.501 A.7, FC 0x6D)",
                "KAMF",
                a::kamf(&k, &supi, &abba).to_hex(),
                &a::kamf_input(&supi, &abba),
                k.expose(),
                explain,
            )
        }
        G5Command::AlgKey(x) => {
            let key = h::<32>(&x.key, "key", "--key")?;
            let ty = type_of(x.ty);
            let input = a::alg_key_input(ty, x.alg).map_err(|e| e.to_string())?;
            let out = a::alg_key(&key, ty, x.alg).map_err(|e| e.to_string())?;
            let mut r = simple(
                "Algorithm key (TS 33.501 A.8, FC 0x69)",
                "key",
                hex::encode(&out),
                &input,
                &key,
                explain,
            )?;
            r.field("note", "the 128 least significant bits of the KDF output");
            Ok(r)
        }
        G5Command::NasKeys(x) => {
            let kamf = Kamf::new(h(&x.kamf, "KAMF", "--kamf")?);
            let (enc, int) = (cipher_alg(&x.enc)?, int_alg(&x.int)?);
            let k = kamf.nas_keys(enc, int);
            let mut r = Report::new("NAS keys (TS 33.501 A.8)");
            r.field("KNASenc", k.enc.to_hex());
            r.field("KNASint", k.int.to_hex());
            if explain {
                for (name, ty, id) in [
                    ("KNASenc", AlgType::NasEnc, enc.number()),
                    ("KNASint", AlgType::NasInt, int.number()),
                ] {
                    r.field(
                        format!("{name} S"),
                        hex::encode(
                            &a::alg_key_input(ty, id)
                                .map_err(|e| e.to_string())?
                                .s()
                                .map_err(|e| e.to_string())?,
                        ),
                    );
                }
                r.field("KDF key", hex::encode(kamf.expose()));
            }
            Ok(r)
        }
        G5Command::AsKeys(x) => {
            let kgnb = Kgnb::new(h(&x.kgnb, "KgNB", "--kgnb")?);
            let (enc, int) = (cipher_alg(&x.enc)?, int_alg(&x.int)?);
            let k = kgnb.as_keys(enc, int);
            let mut r = Report::new("AS keys (TS 33.501 A.8)");
            r.field("KRRCenc", k.rrc_enc.to_hex());
            r.field("KRRCint", k.rrc_int.to_hex());
            r.field("KUPenc", k.up_enc.to_hex());
            r.field("KUPint", k.up_int.to_hex());
            if explain {
                for (name, ty, id) in [
                    ("KRRCenc", AlgType::RrcEnc, enc.number()),
                    ("KRRCint", AlgType::RrcInt, int.number()),
                    ("KUPenc", AlgType::UpEnc, enc.number()),
                    ("KUPint", AlgType::UpInt, int.number()),
                ] {
                    r.field(
                        format!("{name} S"),
                        hex::encode(
                            &a::alg_key_input(ty, id)
                                .map_err(|e| e.to_string())?
                                .s()
                                .map_err(|e| e.to_string())?,
                        ),
                    );
                }
                r.field("KDF key", hex::encode(kgnb.expose()));
            }
            Ok(r)
        }
        G5Command::AccessKey(x) => {
            let kamf = Kamf::new(h(&x.kamf, "KAMF", "--kamf")?);
            let n = count(&x.ul_count, "--ul-count")?;
            let (name, access, out) = match x.kind {
                AccessKind::Kgnb => ("KgNB", AccessType::ThreeGpp, a::kgnb(&kamf, n).to_hex()),
                AccessKind::Kn3iwf => (
                    "KN3IWF",
                    AccessType::NonThreeGpp,
                    a::kn3iwf(&kamf, n).to_hex(),
                ),
                AccessKind::Ktngf => (
                    "KTNGF",
                    AccessType::NonThreeGpp,
                    a::ktngf(&kamf, n).to_hex(),
                ),
                AccessKind::Ktwif => (
                    "KTWIF",
                    AccessType::NonThreeGpp,
                    a::ktwif(&kamf, n).to_hex(),
                ),
                AccessKind::Kwagf => (
                    "KWAGF",
                    AccessType::NonThreeGpp,
                    a::kwagf(&kamf, n).to_hex(),
                ),
            };
            simple(
                "KgNB, KN3IWF, KTNGF, KTWIF, KWAGF (TS 33.501 A.9, FC 0x6E)",
                name,
                out,
                &a::access_key_input(n, access),
                kamf.expose(),
                explain,
            )
        }
        G5Command::Nh(x) => {
            let kamf = Kamf::new(h(&x.kamf, "KAMF", "--kamf")?);
            let sync = h::<32>(&x.sync, "SYNC-input", "--sync")?;
            simple(
                "NH (TS 33.501 A.10, FC 0x6F)",
                "NH",
                a::nh_next(&kamf, &sec_5gs::keys::Nh::new(sync)).to_hex(),
                &a::nh_input(&sync),
                kamf.expose(),
                explain,
            )
        }
        G5Command::KngRanStar(x) => {
            let key = h::<32>(&x.key, "key", "--key")?;
            let t = match x.target {
                TargetArg::Gnb => RanTarget::Gnb,
                TargetArg::NgEnb => RanTarget::NgEnb,
            };
            let input = a::kng_ran_star_input(t, x.pci, x.freq).map_err(|e| e.to_string())?;
            let out = a::kng_ran_star(&key, t, x.pci, x.freq).map_err(|e| e.to_string())?;
            simple(
                "KNG-RAN* (TS 33.501 A.11 / A.12, FC 0x70 / 0x71)",
                "KNG-RAN*",
                out.to_hex(),
                &input,
                &key,
                explain,
            )
        }
        G5Command::KamfPrime(x) => {
            let kamf = Kamf::new(h(&x.kamf, "KAMF", "--kamf")?);
            let n = count(&x.count, "--count")?;
            let kind: MobilityKind = x.kind.into();
            match x.to {
                PrimeTarget::Kamf => simple(
                    "KAMF' (TS 33.501 A.13, FC 0x72)",
                    "KAMF'",
                    a::kamf_prime(&kamf, kind, n).to_hex(),
                    &a::kamf_prime_input(kind, n),
                    kamf.expose(),
                    explain,
                ),
                PrimeTarget::Kasme => simple(
                    "K'ASME from KAMF (TS 33.501 A.14, FC 0x73 / 0x74)",
                    "K'ASME",
                    a::kasme_prime(&kamf, kind, n).to_hex(),
                    &a::kasme_prime_input(kind, n),
                    kamf.expose(),
                    explain,
                ),
            }
        }
        G5Command::KamfFromKasme(x) => {
            let kasme = sec_eps::keys::Kasme::new(h(&x.kasme, "KASME", "--kasme")?);
            match (x.kind, &x.ul_count, &x.nh) {
                (KindArg::Idle, Some(c), _) => {
                    let n = count(c, "--ul-count")?;
                    simple(
                        "KAMF' from KASME, idle (TS 33.501 A.15.1, FC 0x75)",
                        "KAMF'",
                        a::kamf_from_kasme_idle(&kasme, n).to_hex(),
                        &a::kamf_from_kasme_idle_input(n),
                        kasme.expose(),
                        explain,
                    )
                }
                (KindArg::Handover, _, Some(nh)) => {
                    let nh = sec_eps::keys::Nh::new(h(nh, "NH", "--nh")?);
                    simple(
                        "KAMF' from KASME, handover (TS 33.501 A.15.2, FC 0x76)",
                        "KAMF'",
                        a::kamf_from_kasme_handover(&kasme, &nh).to_hex(),
                        &a::kamf_from_kasme_handover_input(nh.expose()),
                        kasme.expose(),
                        explain,
                    )
                }
                _ => Err("idle needs --ul-count, handover needs --nh".into()),
            }
        }
        G5Command::Ksn(x) => {
            let key = h::<32>(&x.key, "key", "--key")?;
            simple(
                "KSN (TS 33.501 A.16, FC 0x79)",
                "KSN",
                a::ksn(&Kgnb::new(key), x.counter).to_hex(),
                &a::ksn_input(x.counter),
                &key,
                explain,
            )
        }
        G5Command::KasmeSrvcc(x) => {
            let kamf = Kamf::new(h(&x.kamf, "KAMF", "--kamf")?);
            let n = count(&x.dl_count, "--dl-count")?;
            simple(
                "KASME_SRVCC (TS 33.501 A.21, FC 0x7D)",
                "KASME_SRVCC",
                a::kasme_srvcc(&kamf, n).to_hex(),
                &a::kasme_srvcc_input(n),
                kamf.expose(),
                explain,
            )
        }
        G5Command::SorMacIausf(x) => {
            let k = Kausf::new(h(&x.kausf, "KAUSF", "--kausf")?);
            let hdr = hex::decode(&x.header).map_err(|e| format!("--header: {e}"))?;
            let data = x
                .data
                .as_deref()
                .map(hex::decode)
                .transpose()
                .map_err(|e| format!("--data: {e}"))?;
            simple(
                "SoR-MAC-IAUSF (TS 33.501 A.17, FC 0x77)",
                "SoR-MAC-IAUSF",
                a::sor_mac_iausf(&k, &hdr, x.counter, data.as_deref()).to_hex(),
                &a::sor_mac_iausf_input(&hdr, x.counter, data.as_deref()),
                k.expose(),
                explain,
            )
        }
        G5Command::SorMacIue(x) => {
            let k = Kausf::new(h(&x.kausf, "KAUSF", "--kausf")?);
            simple(
                "SoR-MAC-IUE (TS 33.501 A.18, FC 0x78)",
                "SoR-MAC-IUE",
                a::sor_mac_iue(&k, x.counter).to_hex(),
                &a::sor_mac_iue_input(x.counter),
                k.expose(),
                explain,
            )
        }
        G5Command::UpuMacIausf(x) => {
            let k = Kausf::new(h(&x.kausf, "KAUSF", "--kausf")?);
            let d = hex::decode(&x.data).map_err(|e| format!("--data: {e}"))?;
            simple(
                "UPU-MAC-IAUSF (TS 33.501 A.19, FC 0x7B)",
                "UPU-MAC-IAUSF",
                a::upu_mac_iausf(&k, &d, x.counter).to_hex(),
                &a::upu_mac_iausf_input(&d, x.counter),
                k.expose(),
                explain,
            )
        }
        G5Command::UpuMacIue(x) => {
            let k = Kausf::new(h(&x.kausf, "KAUSF", "--kausf")?);
            simple(
                "UPU-MAC-IUE (TS 33.501 A.20, FC 0x7C)",
                "UPU-MAC-IUE",
                a::upu_mac_iue(&k, x.counter).to_hex(),
                &a::upu_mac_iue_input(x.counter),
                k.expose(),
                explain,
            )
        }
        G5Command::TnapKey(x) => {
            let p = h::<32>(&x.parent, "parent", "--parent")?;
            let (ngf, usage, name) = (
                Ktngf::new(p),
                match x.usage {
                    UsageArg::Ipsec => UsageType::IpSec,
                    UsageArg::Tnap => UsageType::Tnap,
                    UsageArg::Ft => UsageType::TnapFt,
                },
                match x.usage {
                    UsageArg::Ipsec => "KTIPSec",
                    UsageArg::Tnap => "KTNAP",
                    UsageArg::Ft => "KFT",
                },
            );
            let out = match usage {
                UsageType::IpSec => a::ktipsec(&ngf).to_hex(),
                UsageType::Tnap => a::ktnap(&Ktwif::new(p)).to_hex(),
                UsageType::TnapFt => a::kft(&ngf).to_hex(),
            };
            simple(
                "KTIPSec, KTNAP, KFT (TS 33.501 A.22, FC 0x84)",
                name,
                out,
                &a::tnap_key_input(usage),
                &p,
                explain,
            )
        }
        G5Command::Kiab(x) => {
            let key = h::<32>(&x.key, "key", "--key")?;
            let (cu, du) = (
                ip_octets(&x.cu_ip, "--cu-ip")?,
                ip_octets(&x.du_ip, "--du-ip")?,
            );
            simple(
                "KIAB (TS 33.501 A.23, FC 0x83)",
                "KIAB",
                a::kiab(&key, &cu, &du).to_hex(),
                &a::kiab_input(&cu, &du),
                &key,
                explain,
            )
        }
    }
}

// ---- chain --gen 5g -----------------------------------------------------------------------------------------------------

/// Runs 5G AKA with all four roles from K to the radio keys and compares the network and UE sides.
pub fn run_chain_5g(a_: &super::eps::ChainArgs, explain: bool) -> Result<Report, String> {
    use sec_5gs::{
        aka5g::{Arpf, Ausf, Seaf, Ue, decide},
        hierarchy::AsKeyChain,
    };

    let plmn = plmn(&a_.plmn)?;
    let snn = SnName::from_plmn(&plmn);
    let rand = sec_core::Rand::from_hex(&a_.rand).map_err(|e| format!("--rand: {e}"))?;
    let sqn = h::<6>(&a_.sqn, "SQN", "--sqn")?;
    let amf = h::<2>(&a_.amf, "AMF", "--amf")?;
    let (enc, int) = (cipher_alg(&a_.enc)?, int_alg(&a_.int)?);
    let ul_count = count(&a_.ul_count, "--ul-count")?;
    let supi = Supi::parse(
        a_.supi
            .as_deref()
            .ok_or("--supi is required for --gen 5g")?,
    )
    .map_err(|e| format!("--supi: {e}"))?;
    let abba = Abba(hex::decode(&a_.abba).map_err(|e| format!("--abba: {e}"))?);

    // ARPF -> AUSF -> SEAF
    let arpf = Arpf::new(super::aka::algorithm(&a_.alg)?);
    let he = arpf.generate_he_av(&snn, &rand, &sqn, &amf);
    let (rand_, autn, xres_star, kausf_home) =
        (he.rand, he.autn, he.xres_star.clone(), he.kausf.clone());
    let (se, pending) = Ausf::derive_se_av(he, &snn);

    // UE (a USIM that accepts any SQN: the tool checks derivations, it keeps no state)
    let usim_algo = super::aka::algorithm(&a_.alg)?;
    let mut ue = Ue::new(usim_algo, super::eps::AcceptAny(0));
    let ue_out = ue
        .respond(&snn, &rand_, &autn)
        .map_err(|e| format!("UE rejects the vector: {e}"))?;

    // SEAF check, AUSF check, final decision
    let seaf_ok = Seaf::check_hres_star(&rand_, &ue_out.res_star, &se.hxres_star);
    let ausf = pending.confirm(&ue_out.res_star);
    let confirmed = decide(seaf_ok, ausf).map_err(|e| format!("authentication fails: {e}"))?;
    let kseaf_home = confirmed.kseaf.clone();
    let kamf_net = Seaf::derive_kamf(confirmed.kseaf, &supi, &abba);
    let kamf_ue = ue_out.kamf(&supi, &abba);

    let nas = kamf_net.nas_keys(enc, int);
    let chain = AsKeyChain::new(kamf_net.clone(), ul_count);
    let as_keys = chain.kgnb().as_keys(enc, int);

    let mut r = Report::new(
        "5G chain: K -> KAUSF -> KSEAF -> KAMF -> NAS keys, KgNB, NH, AS keys (TS 33.501)",
    );
    r.field("SNN", snn.as_str());
    r.field("AUTN", autn.to_hex());
    r.field("XRES*", xres_star.to_hex());
    r.field("RES* (UE)", ue_out.res_star.to_hex());
    r.field("HXRES*", se.hxres_star.to_hex());
    r.field("HRES* check (SEAF)", if seaf_ok { "OK" } else { "FAILED" });
    r.field("RES* check (AUSF)", "OK");
    r.field("KAUSF (ARPF/AUSF)", kausf_home.to_hex());
    r.field("KAUSF (UE)", ue_out.kausf.to_hex());
    r.field("KSEAF (AUSF/SEAF)", kseaf_home.to_hex());
    r.field("KSEAF (UE)", ue_out.kseaf.to_hex());
    r.field("KAMF (SEAF/AMF)", kamf_net.to_hex());
    r.field("KAMF (UE)", kamf_ue.to_hex());
    let agree = kausf_home == ue_out.kausf && kseaf_home == ue_out.kseaf && kamf_net == kamf_ue;
    r.field("key agreement", if agree { "OK" } else { "FAILED" });
    r.field("KNASenc", nas.enc.to_hex());
    r.field("KNASint", nas.int.to_hex());
    r.field("KgNB", chain.kgnb().to_hex());
    r.field("NH (NCC 1)", chain.nh().0.to_hex());
    r.field("KRRCenc", as_keys.rrc_enc.to_hex());
    r.field("KRRCint", as_keys.rrc_int.to_hex());
    r.field("KUPenc", as_keys.up_enc.to_hex());
    r.field("KUPint", as_keys.up_int.to_hex());
    if explain {
        let sx = parse_autn(&autn).sqn_xor_ak;
        let q = super::aka::algorithm(&a_.alg)?.f2345(&rand_);
        let (ck, ik) = (Ck::new(*q.ck.expose()), Ik::new(*q.ik.expose()));
        trace(
            &mut r,
            &a::kausf_input(&snn, &sx),
            &ck_ik_key(&ck, &ik),
            true,
        )?;
        r.field(
            "KgNB S",
            hex::encode(
                &a::access_key_input(ul_count, AccessType::ThreeGpp)
                    .s()
                    .map_err(|e| e.to_string())?,
            ),
        );
    }
    if !agree {
        return Err("UE and network disagree (see the fields above)".into());
    }
    Ok(r)
}
