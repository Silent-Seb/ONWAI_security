//! `onwai-sec eps …` and `onwai-sec chain --gen 4g`: the 4G key derivations of TS 33.401 Annex A and the EPS AKA chain.

use clap::{Args, Subcommand, ValueEnum};
use sec_aka::{
    auc::Auc,
    autn::{parse_autn, with_separation_bit},
    sqn::{SqnCheck, SqnPolicy},
    usim::{AmfPolicy, Usim},
};
use sec_ciphers::{CipherAlg, IntegrityAlg};
use sec_core::{Autn, KdfInput, Plmn, Rand, hex};
use sec_eps::{
    annex_a::{self as a, AlgType},
    hierarchy::AsKeyChain,
    keys::{Ck, Ik, Kasme, Kenb},
};

use super::{
    aka::{AlgArgs, algorithm},
    cipher::parse_count,
};
use crate::out::Report;

pub(crate) fn h<const N: usize>(
    text: &str,
    what: &'static str,
    flag: &str,
) -> Result<[u8; N], String> {
    hex::decode_array::<N>(text, what).map_err(|e| format!("{flag}: {e}"))
}

pub(crate) fn plmn(text: &str) -> Result<Plmn, String> {
    Plmn::parse(text)
        .map_err(|e| format!("--plmn: {e} (MCC+MNC digits, for example 00101 or 310260)"))
}

pub(crate) fn count(text: &str, flag: &str) -> Result<u32, String> {
    parse_count(text).map_err(|e| e.replacen("--count", flag, 1))
}

pub(crate) fn cipher_alg(text: &str) -> Result<CipherAlg, String> {
    CipherAlg::parse(text).ok_or_else(|| format!("--enc {text:?}: expected 0-3 or eea0..eea3"))
}

pub(crate) fn int_alg(text: &str) -> Result<IntegrityAlg, String> {
    IntegrityAlg::parse(text).ok_or_else(|| format!("--int {text:?}: expected 0-3 or eia0..eia3"))
}

/// Adds FC, S and the HMAC key (with `--explain`).
pub(crate) fn trace(
    r: &mut Report,
    input: &KdfInput,
    key: &[u8],
    explain: bool,
) -> Result<(), String> {
    if explain {
        let s = input.s().map_err(|e| e.to_string())?;
        r.field(
            "FC",
            hex::encode(&input.fc.octets().map_err(|e| e.to_string())?),
        );
        for (i, p) in input.params.iter().enumerate() {
            r.field(format!("P{i}"), hex::encode(p));
        }
        r.field("S", hex::encode(&s));
        r.field("KDF key", hex::encode(key));
    }
    Ok(())
}

/// The 4G key derivations (TS 33.401 Annex A). `--explain` prints FC, the parameters, S and the HMAC key.
#[derive(Debug, Subcommand)]
pub enum EpsCommand {
    /// A.2: KASME from CK, IK, the serving network and SQN ⊕ AK.
    Kasme(KasmeArgs),
    /// A.3: KeNB from KASME and the uplink NAS COUNT.
    Kenb(KenbArgs),
    /// A.4: NH from KASME and SYNC-input (the new KeNB for the first NH, the previous NH afterwards).
    Nh(NhArgs),
    /// A.5: KeNB* from KeNB (horizontal) or NH (vertical), the target PCI and EARFCN-DL.
    KenbStar(KenbStarArgs),
    /// A.7: one algorithm key (type distinguisher and algorithm identity given explicitly).
    AlgKey(AlgKeyArgs),
    /// A.7: KNASenc and KNASint from KASME.
    NasKeys(NasKeysArgs),
    /// A.7: KRRCenc, KRRCint, KUPenc and KUPint from KeNB.
    AsKeys(AsKeysArgs),
    /// A.8 / A.12 / A.13: CK', IK' (or CKSRVCC, IKSRVCC) from KASME for mobility to UTRAN/GERAN.
    CkIk(CkIkArgs),
    /// A.9: the NAS-token for RAU from E-UTRAN.
    NasToken(NasTokenArgs),
    /// A.10 / A.11: the mapped K'ASME from CK ‖ IK and the nonce(s).
    KasmeMapped(KasmeMappedArgs),
    /// A.15 / A.16 / A.18: S-KeNB (S-KgNB), LWIP-PSK or S-KWT from KeNB and a counter.
    SecondaryKey(SecondaryKeyArgs),
    /// A.17: K_n for IOPS subscriber key separation.
    IopsKn(IopsKnArgs),
}

#[derive(Debug, Args)]
pub struct KasmeArgs {
    /// CK, 16 octets hex.
    #[arg(long)]
    ck: String,
    /// IK, 16 octets hex.
    #[arg(long)]
    ik: String,
    /// Serving network: MCC followed by MNC (2 or 3 digits), for example 00101.
    #[arg(long)]
    pub(crate) plmn: String,
    /// SQN ⊕ AK, 6 octets hex (the first 6 octets of AUTN).
    #[arg(long, conflicts_with = "autn", required_unless_present = "autn")]
    sqn_xor_ak: Option<String>,
    /// AUTN, 16 octets hex: SQN ⊕ AK is taken from it.
    #[arg(long)]
    autn: Option<String>,
}

#[derive(Debug, Args)]
pub struct KenbArgs {
    /// KASME, 32 octets hex.
    #[arg(long)]
    kasme: String,
    /// Uplink NAS COUNT, decimal or 0x hex (0xFFFFFFFF for a mapped context).
    #[arg(long)]
    pub(crate) ul_count: String,
}

#[derive(Debug, Args)]
pub struct NhArgs {
    /// KASME, 32 octets hex.
    #[arg(long)]
    kasme: String,
    /// SYNC-input, 32 octets hex.
    #[arg(long)]
    sync: String,
}

#[derive(Debug, Args)]
pub struct KenbStarArgs {
    /// The input key: the current KeNB (horizontal) or the fresh NH (vertical), 32 octets hex.
    #[arg(long)]
    key: String,
    /// Target physical cell identity.
    #[arg(long)]
    pci: u16,
    /// Target downlink EARFCN (0..=262143; above 65535 the parameter is 3 octets long).
    #[arg(long)]
    earfcn: u32,
}

/// The algorithm type distinguisher of Table A.7-1.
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
    /// KASME (NAS keys) or KeNB (RRC and UP keys), 32 octets hex.
    #[arg(long)]
    key: String,
    /// Algorithm type distinguisher.
    #[arg(long = "type", value_enum)]
    ty: TypeArg,
    /// Algorithm identity 0..=15 (EEA/EIA number).
    #[arg(long)]
    alg: u8,
}

#[derive(Debug, Args)]
pub struct NasKeysArgs {
    /// KASME, 32 octets hex.
    #[arg(long)]
    kasme: String,
    /// Ciphering algorithm: 0-3 or eea0..eea3.
    #[arg(long)]
    pub(crate) enc: String,
    /// Integrity algorithm: 0-3 or eia0..eia3.
    #[arg(long)]
    pub(crate) int: String,
}

#[derive(Debug, Args)]
pub struct AsKeysArgs {
    /// KeNB, 32 octets hex.
    #[arg(long)]
    kenb: String,
    /// Ciphering algorithm: 0-3 or eea0..eea3.
    #[arg(long)]
    pub(crate) enc: String,
    /// Integrity algorithm: 0-3 or eia0..eia3.
    #[arg(long)]
    pub(crate) int: String,
}

/// Which CK/IK derivation.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CkIkKind {
    /// A.8: handover to UTRAN/GERAN, with the downlink NAS COUNT.
    Handover,
    /// A.12: SRVCC (KASME or KASME_SRVCC), with the downlink NAS COUNT.
    Srvcc,
    /// A.13: idle mode mobility, with the uplink NAS COUNT.
    Idle,
}

#[derive(Debug, Args)]
pub struct CkIkArgs {
    /// Which derivation.
    #[arg(long, value_enum)]
    kind: CkIkKind,
    /// KASME (or KASME_SRVCC), 32 octets hex.
    #[arg(long)]
    kasme: String,
    /// NAS COUNT (downlink for handover and srvcc, uplink for idle), decimal or 0x hex.
    #[arg(long)]
    count: String,
}

#[derive(Debug, Args)]
pub struct NasTokenArgs {
    /// KASME, 32 octets hex.
    #[arg(long)]
    kasme: String,
    /// Uplink NAS COUNT, decimal or 0x hex.
    #[arg(long)]
    pub(crate) ul_count: String,
}

#[derive(Debug, Args)]
pub struct KasmeMappedArgs {
    /// CK, 16 octets hex.
    #[arg(long)]
    ck: String,
    /// IK, 16 octets hex.
    #[arg(long)]
    ik: String,
    /// NONCE_MME, 32 bits (decimal or 0x hex).
    #[arg(long)]
    nonce_mme: String,
    /// NONCE_UE, 32 bits: if given the idle mode derivation A.11 is used, otherwise the handover derivation A.10.
    #[arg(long)]
    nonce_ue: Option<String>,
}

/// Which secondary key.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum SecondaryKind {
    /// A.15: S-KeNB / S-KgNB with the SCG counter.
    SKenb,
    /// A.16: LWIP-PSK with the LWIP counter.
    LwipPsk,
    /// A.18: S-KWT with the WT counter.
    SKwt,
}

#[derive(Debug, Args)]
pub struct SecondaryKeyArgs {
    /// Which key.
    #[arg(long, value_enum)]
    kind: SecondaryKind,
    /// KeNB, 32 octets hex.
    #[arg(long)]
    kenb: String,
    /// The counter (16 bits).
    #[arg(long)]
    counter: u16,
}

#[derive(Debug, Args)]
pub struct IopsKnArgs {
    /// The IOPS master key MK, hex (any length: it is the HMAC key).
    #[arg(long)]
    mk: String,
    /// f(n), hex (proprietary, see Annex F).
    #[arg(long)]
    fn_n: String,
    /// The IMSI as the octets the operator profile uses, hex (**verify**: coding not specified).
    #[arg(long)]
    imsi: String,
}

pub fn run(c: &EpsCommand, explain: bool) -> Result<Report, String> {
    match c {
        EpsCommand::Kasme(x) => {
            let ck = Ck::new(h(&x.ck, "CK", "--ck")?);
            let ik = Ik::new(h(&x.ik, "IK", "--ik")?);
            let plmn = plmn(&x.plmn)?;
            let sx = match (&x.sqn_xor_ak, &x.autn) {
                (Some(s), _) => h::<6>(s, "SQN xor AK", "--sqn-xor-ak")?,
                (None, Some(au)) => {
                    parse_autn(&Autn::from_hex(au).map_err(|e| format!("--autn: {e}"))?).sqn_xor_ak
                }
                (None, None) => unreachable!("clap requires one of them"),
            };
            let mut r = Report::new("KASME (TS 33.401 A.2, FC 0x10)");
            r.field("SN id", plmn.sn_id().to_hex());
            r.field("SQN xor AK", hex::encode(&sx));
            r.field("KASME", a::kasme(&ck, &ik, &plmn, &sx).to_hex());
            let mut key = ck.expose().to_vec();
            key.extend_from_slice(ik.expose());
            trace(&mut r, &a::kasme_input(&plmn, &sx), &key, explain)?;
            Ok(r)
        }
        EpsCommand::Kenb(x) => {
            let kasme = Kasme::new(h(&x.kasme, "KASME", "--kasme")?);
            let n = count(&x.ul_count, "--ul-count")?;
            let mut r = Report::new("KeNB (TS 33.401 A.3, FC 0x11)");
            r.field("uplink NAS COUNT", hex::encode(&n.to_be_bytes()));
            r.field("KeNB", a::kenb(&kasme, n).to_hex());
            trace(&mut r, &a::kenb_input(n), kasme.expose(), explain)?;
            Ok(r)
        }
        EpsCommand::Nh(x) => {
            let kasme = Kasme::new(h(&x.kasme, "KASME", "--kasme")?);
            let sync = h::<32>(&x.sync, "SYNC-input", "--sync")?;
            let mut r = Report::new("NH (TS 33.401 A.4, FC 0x12)");
            r.field(
                "NH",
                a::nh_next(&kasme, &sec_eps::keys::Nh::new(sync)).to_hex(),
            );
            trace(&mut r, &a::nh_input(&sync), kasme.expose(), explain)?;
            Ok(r)
        }
        EpsCommand::KenbStar(x) => {
            let key = h::<32>(&x.key, "key", "--key")?;
            let input = a::kenb_star_input(x.pci, x.earfcn).map_err(|e| e.to_string())?;
            let mut r = Report::new("KeNB* (TS 33.401 A.5, FC 0x13)");
            r.field(
                "KeNB*",
                a::kenb_star(&key, x.pci, x.earfcn)
                    .map_err(|e| e.to_string())?
                    .to_hex(),
            );
            trace(&mut r, &input, &key, explain)?;
            Ok(r)
        }
        EpsCommand::AlgKey(x) => {
            let key = h::<32>(&x.key, "key", "--key")?;
            let ty = match x.ty {
                TypeArg::NasEnc => AlgType::NasEnc,
                TypeArg::NasInt => AlgType::NasInt,
                TypeArg::RrcEnc => AlgType::RrcEnc,
                TypeArg::RrcInt => AlgType::RrcInt,
                TypeArg::UpEnc => AlgType::UpEnc,
                TypeArg::UpInt => AlgType::UpInt,
            };
            let input = a::alg_key_input(ty, x.alg).map_err(|e| e.to_string())?;
            let mut r = Report::new("Algorithm key (TS 33.401 A.7, FC 0x15)");
            r.field(
                "key",
                hex::encode(&a::alg_key(&key, ty, x.alg).map_err(|e| e.to_string())?),
            );
            r.field("note", "the 128 least significant bits of the KDF output");
            trace(&mut r, &input, &key, explain)?;
            Ok(r)
        }
        EpsCommand::NasKeys(x) => {
            let kasme = Kasme::new(h(&x.kasme, "KASME", "--kasme")?);
            let (enc, int) = (cipher_alg(&x.enc)?, int_alg(&x.int)?);
            let k = kasme.nas_keys(enc, int);
            let mut r = Report::new("NAS keys (TS 33.401 A.7)");
            r.field("KNASenc", k.enc.to_hex());
            r.field("KNASint", k.int.to_hex());
            if explain {
                for (name, ty, id) in [
                    ("KNASenc", AlgType::NasEnc, enc.number()),
                    ("KNASint", AlgType::NasInt, int.number()),
                ] {
                    r.field(
                        format!("{name} S"),
                        hex::encode(&a::alg_key_input(ty, id).unwrap().s().unwrap()),
                    );
                }
                r.field("KDF key", hex::encode(kasme.expose()));
            }
            Ok(r)
        }
        EpsCommand::AsKeys(x) => {
            let kenb = Kenb::new(h(&x.kenb, "KeNB", "--kenb")?);
            let (enc, int) = (cipher_alg(&x.enc)?, int_alg(&x.int)?);
            let k = kenb.as_keys(enc, int);
            let mut r = Report::new("AS keys (TS 33.401 A.7)");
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
                        hex::encode(&a::alg_key_input(ty, id).unwrap().s().unwrap()),
                    );
                }
                r.field("KDF key", hex::encode(kenb.expose()));
            }
            Ok(r)
        }
        EpsCommand::CkIk(x) => {
            let kasme = Kasme::new(h(&x.kasme, "KASME", "--kasme")?);
            let n = count(&x.count, "--count")?;
            let (title, input, (ck, ik)) = match x.kind {
                CkIkKind::Handover => (
                    "CK', IK' at handover (TS 33.401 A.8, FC 0x16)",
                    a::ck_ik_handover_input(n),
                    a::ck_ik_handover(&kasme, n),
                ),
                CkIkKind::Srvcc => (
                    "CKSRVCC, IKSRVCC (TS 33.401 A.12, FC 0x1A)",
                    a::ck_ik_srvcc_input(n),
                    a::ck_ik_srvcc(&kasme, n),
                ),
                CkIkKind::Idle => (
                    "CK', IK' at idle mobility (TS 33.401 A.13, FC 0x1B)",
                    a::ck_ik_idle_input(n),
                    a::ck_ik_idle(&kasme, n),
                ),
            };
            let mut r = Report::new(title);
            r.field("NAS COUNT", hex::encode(&n.to_be_bytes()));
            r.field("CK", ck.to_hex());
            r.field("IK", ik.to_hex());
            trace(&mut r, &input, kasme.expose(), explain)?;
            Ok(r)
        }
        EpsCommand::NasToken(x) => {
            let kasme = Kasme::new(h(&x.kasme, "KASME", "--kasme")?);
            let n = count(&x.ul_count, "--ul-count")?;
            let t = a::nas_token(&kasme, n);
            let mut r = Report::new("NAS-token (TS 33.401 A.9, FC 0x17)");
            r.field("NAS-token", t.to_hex());
            r.field("truncated (16 LSB)", hex::encode(&t.truncated()));
            trace(&mut r, &a::nas_token_input(n), kasme.expose(), explain)?;
            Ok(r)
        }
        EpsCommand::KasmeMapped(x) => {
            let ck = Ck::new(h(&x.ck, "CK", "--ck")?);
            let ik = Ik::new(h(&x.ik, "IK", "--ik")?);
            let nm = count(&x.nonce_mme, "--nonce-mme")?;
            let mut key = ck.expose().to_vec();
            key.extend_from_slice(ik.expose());
            let (title, input, out) = match &x.nonce_ue {
                None => (
                    "K'ASME at handover (TS 33.401 A.10, FC 0x18)",
                    a::kasme_mapped_handover_input(nm),
                    a::kasme_mapped_handover(&ck, &ik, nm),
                ),
                Some(nu) => {
                    let nu = count(nu, "--nonce-ue")?;
                    (
                        "K'ASME at idle mobility (TS 33.401 A.11, FC 0x19)",
                        a::kasme_mapped_idle_input(nu, nm),
                        a::kasme_mapped_idle(&ck, &ik, nu, nm),
                    )
                }
            };
            let mut r = Report::new(title);
            r.field("K'ASME", out.to_hex());
            trace(&mut r, &input, &key, explain)?;
            Ok(r)
        }
        EpsCommand::SecondaryKey(x) => {
            let kenb = Kenb::new(h(&x.kenb, "KeNB", "--kenb")?);
            let (title, name, input, out) = match x.kind {
                SecondaryKind::SKenb => (
                    "S-KeNB (TS 33.401 A.15, FC 0x1C)",
                    "S-KeNB",
                    a::s_kenb_input(x.counter),
                    a::s_kenb(&kenb, x.counter).to_hex(),
                ),
                SecondaryKind::LwipPsk => (
                    "LWIP-PSK (TS 33.401 A.16, FC 0x1E)",
                    "LWIP-PSK",
                    a::lwip_psk_input(x.counter),
                    a::lwip_psk(&kenb, x.counter).to_hex(),
                ),
                SecondaryKind::SKwt => (
                    "S-KWT (TS 33.401 A.18, FC 0x1F)",
                    "S-KWT",
                    a::s_kwt_input(x.counter),
                    a::s_kwt(&kenb, x.counter).to_hex(),
                ),
            };
            let mut r = Report::new(title);
            r.field(name, out);
            trace(&mut r, &input, kenb.expose(), explain)?;
            Ok(r)
        }
        EpsCommand::IopsKn(x) => {
            let mk = hex::decode(&x.mk).map_err(|e| format!("--mk: {e}"))?;
            let f = hex::decode(&x.fn_n).map_err(|e| format!("--fn-n: {e}"))?;
            let imsi = hex::decode(&x.imsi).map_err(|e| format!("--imsi: {e}"))?;
            let kn = a::iops_kn(&mk, &f, &imsi).map_err(|e| e.to_string())?;
            let mut r = Report::new("K_n for IOPS (TS 33.401 A.17, FC 0x1D)");
            r.field("K_n", kn.to_hex());
            trace(&mut r, &a::iops_kn_input(&f, &imsi), &mk, explain)?;
            Ok(r)
        }
    }
}

// ---- chain --------------------------------------------------------------------------------------------------------------

/// Generation of the chain.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Gen {
    /// 4G EPS (TS 33.401).
    #[value(name = "4g")]
    G4,
    /// 5G (TS 33.501, 5G AKA).
    #[value(name = "5g")]
    G5,
}

/// Runs the whole chain from K to the radio keys: AKA vector, the UE-side check, KASME, NAS keys, KeNB, NH, AS keys.
#[derive(Debug, Args)]
pub struct ChainArgs {
    // fields are read by the 5G chain as well
    /// 4g or 5g.
    #[arg(long = "gen", value_enum)]
    pub(crate) generation: Gen,
    #[command(flatten)]
    pub(crate) alg: AlgArgs,
    /// RAND, 16 octets hex.
    #[arg(long)]
    pub(crate) rand: String,
    /// SQN, 6 octets hex.
    #[arg(long)]
    pub(crate) sqn: String,
    /// AMF, 2 octets hex (the separation bit is set by the HSS, 6.1.2).
    #[arg(long, default_value = "8000")]
    pub(crate) amf: String,
    /// Serving network: MCC followed by MNC, for example 00101.
    #[arg(long)]
    pub(crate) plmn: String,
    /// Ciphering algorithm: 0-3 or eea0..eea3.
    #[arg(long, default_value = "eea2")]
    pub(crate) enc: String,
    /// Integrity algorithm: 0-3 or eia0..eia3.
    #[arg(long, default_value = "eia2")]
    pub(crate) int: String,
    /// Uplink NAS COUNT of the message that triggered the AS security (A.3 / TS 33.501 A.9).
    #[arg(long, default_value = "0")]
    pub(crate) ul_count: String,
    /// 5g only: the SUPI (IMSI digits or NAI) for the KAMF derivation.
    #[arg(long)]
    pub(crate) supi: Option<String>,
    /// 5g only: the ABBA parameter, hex.
    #[arg(long, default_value = "0000")]
    pub(crate) abba: String,
}

/// A policy that accepts every SQN: the tool verifies derivations, it is not a USIM with state.
pub(crate) struct AcceptAny(pub(crate) u64);

impl SqnPolicy for AcceptAny {
    fn check_and_accept(&mut self, sqn: u64) -> SqnCheck {
        self.0 = sqn;
        SqnCheck::Fresh
    }
    fn sqn_ms(&self) -> u64 {
        self.0
    }
}

pub fn run_chain(a_: &ChainArgs, explain: bool) -> Result<Report, String> {
    match a_.generation {
        Gen::G4 => run_chain_4g(a_, explain),
        Gen::G5 => super::g5::run_chain_5g(a_, explain),
    }
}

fn run_chain_4g(a_: &ChainArgs, explain: bool) -> Result<Report, String> {
    let plmn = plmn(&a_.plmn)?;
    let rand = Rand::from_hex(&a_.rand).map_err(|e| format!("--rand: {e}"))?;
    let sqn = h::<6>(&a_.sqn, "SQN", "--sqn")?;
    let amf = h::<2>(&a_.amf, "AMF", "--amf")?;
    let (enc, int) = (cipher_alg(&a_.enc)?, int_alg(&a_.int)?);
    let ul_count = count(&a_.ul_count, "--ul-count")?;

    // HSS: quintet with the separation bit, then KASME (A.2)
    let amf = with_separation_bit(&amf, true);
    let hss = Auc::new(algorithm(&a_.alg)?);
    let q = hss.generate(&rand, &sqn, &amf);
    let sx = parse_autn(&q.autn).sqn_xor_ak;
    let (ck, ik) = (Ck::new(*q.ck.expose()), Ik::new(*q.ik.expose()));
    let kasme = a::kasme(&ck, &ik, &plmn, &sx);

    // UE: USIM checks AUTN (separation bit, MAC) and answers; the ME derives KASME
    let mut usim = Usim::new(
        algorithm(&a_.alg)?,
        AcceptAny(0),
        AmfPolicy::RequireSeparationBit,
    );
    let ok = usim
        .authenticate(&rand, &q.autn)
        .map_err(|e| format!("UE rejects the vector: {e}"))?;
    let ue_kasme = a::kasme(
        &Ck::new(*ok.ck.expose()),
        &Ik::new(*ok.ik.expose()),
        &plmn,
        &ok.sqn_xor_ak,
    );

    let nas = kasme.nas_keys(enc, int);
    let chain = AsKeyChain::new(kasme.clone(), ul_count);
    let as_keys = chain.kenb().as_keys(enc, int);

    let mut r = Report::new("4G chain: K -> KASME -> NAS keys, KeNB, NH, AS keys (TS 33.401)");
    r.field("SN id", plmn.sn_id().to_hex());
    r.field("AMF (separation bit set)", hex::encode(&amf));
    r.field("AUTN", q.autn.to_hex());
    r.field("XRES", q.xres.to_hex());
    r.field("RES (UE)", ok.res.to_hex());
    r.field(
        "RES check",
        if ok.res.ct_eq(&q.xres) {
            "OK"
        } else {
            "FAILED"
        },
    );
    r.field("CK", ck.to_hex());
    r.field("IK", ik.to_hex());
    r.field("SQN xor AK", hex::encode(&sx));
    r.field("KASME (HSS/MME)", kasme.to_hex());
    r.field("KASME (UE)", ue_kasme.to_hex());
    r.field(
        "KASME check",
        if kasme == ue_kasme { "OK" } else { "FAILED" },
    );
    r.field("KNASenc", nas.enc.to_hex());
    r.field("KNASint", nas.int.to_hex());
    r.field("KeNB", chain.kenb().to_hex());
    r.field("NH (NCC 1)", chain.nh().0.to_hex());
    r.field("KRRCenc", as_keys.rrc_enc.to_hex());
    r.field("KRRCint", as_keys.rrc_int.to_hex());
    r.field("KUPenc", as_keys.up_enc.to_hex());
    r.field("KUPint", as_keys.up_int.to_hex());
    if explain {
        trace(
            &mut r,
            &a::kasme_input(&plmn, &sx),
            &[ck.expose().as_slice(), ik.expose().as_slice()].concat(),
            true,
        )?;
        r.field(
            "KeNB S",
            hex::encode(&a::kenb_input(ul_count).s().map_err(|e| e.to_string())?),
        );
    }
    if kasme != ue_kasme || !ok.res.ct_eq(&q.xres) {
        return Err("UE and network disagree (see the report above)".into());
    }
    Ok(r)
}
