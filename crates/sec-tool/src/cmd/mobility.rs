//! `onwai-sec mobility …`: the key handling of 5GS mobility and of the interworking with EPS (TS 33.501 6.9, 8.x), run for all
//! roles at once so the values of the source AMF, the target AMF, the RAN and the UE can be compared with a trace.

use clap::{Args, Subcommand, ValueEnum};
use sec_5gs::{
    annex_a::{RanTarget, kng_ran_star},
    handover::{
        N2KeyHandling, NasContext, SourceAmf, source_amf_registration, target_amf_n2,
        target_amf_registration, ue_n2_handover,
    },
    hierarchy::AsKeyChain,
    interworking::{
        handover_to_5g, handover_to_eps, map_to_5g_idle, map_to_eps_idle, ue_handover_to_5g,
        ue_handover_to_eps,
    },
    keys::{Kamf, KnasInt},
    nas_container::{IntraN1Container, KeySetType, N1ToS1Container, NgKsi, S1ToN1Container},
};
use sec_ciphers::{CipherAlg, IntegrityAlg};
use sec_core::hex;
use sec_eps::{
    hierarchy::AsKeyChain as EpsChain,
    keys::{Kasme, Nh as EpsNh},
};

use sec_5gs::annex_a::{
    MobilityKind, kamf_from_kasme_handover_input, kamf_from_kasme_idle_input, kamf_prime_input,
    kasme_prime_input,
};
use sec_core::KdfInput;

use super::eps::{cipher_alg, count, h, int_alg};
use crate::out::Report;

/// Mobility commands.
#[derive(Debug, Subcommand)]
pub enum MobilityCommand {
    /// N2 handover: source AMF transfer, target AMF container and `{NH, NCC}`, target RAN KNG-RAN* and the UE, with the check that RAN and UE agree.
    N2(N2Args),
    /// Mobility registration update / key refresh: horizontal KAMF' (A.13), NAS keys and the new initial KgNB.
    Register(RegisterArgs),
    /// 5GS to EPS (8.6.1): K'ASME for idle mode mobility (--tau-ul-count) or handover (--dl-count) and, for handover, KeNB, `{NH, NCC = 2}` and the container.
    ToEps(ToEpsArgs),
    /// EPS to 5GS (8.6.2): KAMF' for idle mode mobility (--tau-ul-count) or handover (--nh), temporary KgNB and the S1 mode to N1 mode container.
    #[command(name = "to-5g")]
    To5g(To5gArgs),
    /// Parses a NAS transparent container (Intra N1 mode, S1 mode to N1 mode) and checks its NAS MAC with a given KNASint.
    Container(ContainerArgs),
}

/// How the source AMF treats the KAMF.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ModeArg {
    /// The KAMF and the AS context are unchanged: a fresh NH.
    Unchanged,
    /// A new KAMF is active in NAS but the AS context is not re-keyed (keyAmfChangeInd).
    Rekey,
    /// Horizontal KAMF derivation (keyAmfHDerivationInd).
    Horizontal,
}

/// `mobility n2` arguments.
#[derive(Debug, Args)]
pub struct N2Args {
    /// KAMF of the source AMF, 32 octets hex.
    #[arg(long)]
    kamf: String,
    /// ngKSI value 0..=6 (native context).
    #[arg(long, default_value_t = 0)]
    ngksi: u8,
    /// Uplink NAS COUNT of the context.
    #[arg(long)]
    ul_count: String,
    /// Downlink NAS COUNT of the source AMF (the next to send).
    #[arg(long)]
    dl_count: String,
    /// The UE's stored downlink NAS COUNT (default: one below the AMF's).
    #[arg(long)]
    ue_dl_count: Option<String>,
    /// Uplink NAS COUNT of the Security Mode Complete that set up the AS context (KgNB, NH chain).
    #[arg(long)]
    chain_ul_count: String,
    /// Uplink COUNT of the last successful Security Mode Complete (needed for --mode rekey).
    #[arg(long)]
    smc_ul_count: Option<String>,
    /// Source AMF key handling.
    #[arg(long, value_enum, default_value = "unchanged")]
    mode: ModeArg,
    /// The target AMF selects other NAS algorithms than the source AMF (Intra N1 container without a new KAMF).
    #[arg(long)]
    algs_changed: bool,
    /// NAS ciphering algorithm selected by the target AMF (default NEA2).
    #[arg(long, default_value = "2")]
    enc: String,
    /// NAS integrity algorithm selected by the target AMF (default NIA2; the container MAC needs an implemented one).
    #[arg(long, default_value = "2")]
    int: String,
    /// Target physical cell id.
    #[arg(long)]
    pci: u16,
    /// ARFCN-DL of the target cell (up to 24 bits).
    #[arg(long)]
    arfcn: u32,
}

/// `mobility register` arguments.
#[derive(Debug, Args)]
pub struct RegisterArgs {
    /// Current KAMF, 32 octets hex.
    #[arg(long)]
    kamf: String,
    /// Uplink NAS COUNT of the Registration Request (or initial NAS message).
    #[arg(long)]
    request_ul_count: String,
    /// Uplink NAS COUNT of the NAS Security Mode Complete, for the new initial KgNB.
    #[arg(long)]
    smc_ul_count: String,
    /// NAS ciphering algorithm.
    #[arg(long, default_value = "2")]
    enc: String,
    /// NAS integrity algorithm.
    #[arg(long, default_value = "2")]
    int: String,
}

/// `mobility to-eps` arguments.
#[derive(Debug, Args)]
pub struct ToEpsArgs {
    /// KAMF, 32 octets hex.
    #[arg(long)]
    kamf: String,
    /// ngKSI value 0..=6.
    #[arg(long, default_value_t = 0)]
    ngksi: u8,
    /// Idle mode mobility: the uplink NAS COUNT of the TAU / Attach request (A.14.1).
    #[arg(
        long,
        conflicts_with = "dl_count",
        required_unless_present = "dl_count"
    )]
    tau_ul_count: Option<String>,
    /// Handover: the downlink NAS COUNT (A.14.2).
    #[arg(long)]
    dl_count: Option<String>,
    /// The UE side of a handover: its stored downlink NAS COUNT; the COUNT is then estimated from the 8 LSB of --dl-count.
    #[arg(long, requires = "dl_count")]
    ue_stored_dl_count: Option<String>,
    /// Uplink NAS COUNT of the 5G context (becomes the EPS uplink COUNT).
    #[arg(long, default_value = "0")]
    ul_count: String,
}

/// `mobility to-5g` arguments.
#[derive(Debug, Args)]
pub struct To5gArgs {
    /// KASME, 32 octets hex.
    #[arg(long)]
    kasme: String,
    /// eKSI value 0..=6.
    #[arg(long, default_value_t = 0)]
    eksi: u8,
    /// Idle mode mobility: the uplink EPS NAS COUNT of the TAU request in the Registration Request (A.15.1).
    #[arg(long, conflicts_with = "nh", required_unless_present = "nh")]
    tau_ul_count: Option<String>,
    /// Handover: the NH of the source MME's context, 32 octets hex (A.15.2).
    #[arg(long, requires = "ncc")]
    nh: Option<String>,
    /// NCC of that NH (1..=7).
    #[arg(long)]
    ncc: Option<u8>,
    /// For the UE side: the uplink NAS COUNT from which the EPS context's KeNB (and so the NH chain) was derived.
    #[arg(long, requires = "nh")]
    eps_chain_ul_count: Option<String>,
    /// NAS ciphering algorithm selected by the AMF.
    #[arg(long, default_value = "2")]
    enc: String,
    /// NAS integrity algorithm selected by the AMF.
    #[arg(long, default_value = "2")]
    int: String,
}

/// The kind of container.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ContainerKind {
    /// Intra N1 mode NAS transparent container (TS 24.501 9.11.2.6), 7 octets of value.
    Intra,
    /// S1 mode to N1 mode NAS transparent container (9.11.2.9), 8 octets of value.
    S1ToN1,
}

/// `mobility container` arguments.
#[derive(Debug, Args)]
pub struct ContainerArgs {
    /// Which container.
    #[arg(long, value_enum)]
    kind: ContainerKind,
    /// The value part (after IEI and length), hex.
    #[arg(long)]
    value: String,
    /// KNASint of the context the MAC was made with, 16 octets hex. Without it only the fields are decoded.
    #[arg(long)]
    knas_int: Option<String>,
}

fn ngksi(v: u8, what: &str) -> Result<NgKsi, String> {
    NgKsi::new(v, KeySetType::Native).map_err(|e| format!("{what}: {e}"))
}

fn algs(enc: &str, int: &str) -> Result<(CipherAlg, IntegrityAlg), String> {
    Ok((cipher_alg(enc)?, int_alg(int)?))
}

/// `--explain`: the KDF input string S of a derivation.
fn explain_s(r: &mut Report, explain: bool, what: &str, input: &KdfInput) {
    if explain && let Ok(s) = input.s() {
        r.field(format!("S of {what}"), hex::encode(&s));
    }
}

fn flag(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

/// Runs a subcommand.
pub fn run(c: &MobilityCommand, explain: bool) -> Result<Report, String> {
    match c {
        MobilityCommand::N2(a) => {
            let kamf = Kamf::new(h(&a.kamf, "KAMF", "--kamf")?);
            let (enc, int) = algs(&a.enc, &a.int)?;
            let ul = count(&a.ul_count, "--ul-count")?;
            let dl = count(&a.dl_count, "--dl-count")?;
            let ue_dl = match &a.ue_dl_count {
                Some(t) => count(t, "--ue-dl-count")?,
                None => dl.saturating_sub(1),
            };
            let chain_ul = count(&a.chain_ul_count, "--chain-ul-count")?;
            let smc_ul = a
                .smc_ul_count
                .as_deref()
                .map(|t| count(t, "--smc-ul-count"))
                .transpose()?;
            let ctx = NasContext {
                kamf: kamf.clone(),
                ngksi: ngksi(a.ngksi, "--ngksi")?,
                ul_count: ul,
                dl_count: dl,
                enc: CipherAlg::Aes,
                int: IntegrityAlg::Aes,
            };
            let handling = match a.mode {
                ModeArg::Unchanged => N2KeyHandling::Unchanged,
                ModeArg::Rekey => N2KeyHandling::AsRekeyRequired {
                    ul_count_of_last_smc: smc_ul.ok_or("--mode rekey needs --smc-ul-count")?,
                },
                ModeArg::Horizontal => N2KeyHandling::Horizontal,
            };
            let mut source = SourceAmf {
                context: ctx.clone(),
                chain: AsKeyChain::new(kamf.clone(), chain_ul),
            };
            let t = source.n2_handover(handling);
            let target = target_amf_n2(&t, enc, int, a.algs_changed).map_err(|e| e.to_string())?;
            let ran = kng_ran_star(target.to_ran.nh.expose(), RanTarget::Gnb, a.pci, a.arfcn)
                .map_err(|e| e.to_string())?;
            let ue = ue_n2_handover(
                &NasContext {
                    dl_count: ue_dl,
                    ..ctx
                },
                &AsKeyChain::new(kamf, chain_ul),
                target.container.as_ref(),
                t.ncc,
                t.key_amf_change_ind,
                smc_ul.unwrap_or(chain_ul),
                RanTarget::Gnb,
                a.pci,
                a.arfcn,
            )
            .map_err(|e| e.to_string())?;
            let mut r = Report::new("N2 handover (TS 33.501 6.9.2.3.3, 6.9.2.3.4)");
            if t.key_amf_h_derivation_ind {
                explain_s(
                    &mut r,
                    explain,
                    "KAMF' (A.13, handover)",
                    &kamf_prime_input(MobilityKind::Handover, dl),
                );
            }
            r.field("source: KAMF sent", t.kamf.to_hex());
            r.field("source: NH (or KgNB if NCC 0)", t.nh.to_hex());
            r.field("source: NCC", t.ncc.to_string());
            r.field("source: keyAmfChangeInd", flag(t.key_amf_change_ind));
            r.field(
                "source: keyAmfHDerivationInd",
                flag(t.key_amf_h_derivation_ind),
            );
            r.field("source: DL NAS COUNT used", t.dl_count.to_string());
            r.field(
                "source: DL NAS COUNT after",
                source.context.dl_count.to_string(),
            );
            match &target.container {
                Some(cn) => {
                    r.field("target: Intra N1 container", hex::encode(&cn.to_bytes()));
                    r.field("target: K_AMF_change_flag", flag(cn.key_amf_change));
                }
                None => {
                    r.field(
                        "target: Intra N1 container",
                        "none (no KAMF and no algorithm change)",
                    );
                }
            }
            r.field("target: NSCI", flag(target.to_ran.nsci));
            r.field("target: stored NH", target.stored_nh.to_hex());
            r.field("target: stored NCC", target.stored_ncc.to_string());
            r.field(
                "target: counters UL/DL",
                format!("{}/{}", target.context.ul_count, target.context.dl_count),
            );
            r.field("RAN: KNG-RAN* (A.11)", ran.to_hex());
            r.field("UE: KAMF", ue.context.kamf.to_hex());
            r.field(
                "UE: counters UL/DL",
                format!("{}/{}", ue.context.ul_count, ue.context.dl_count),
            );
            r.field("UE: KgNB", ue.chain.kgnb().to_hex());
            r.field(
                "UE KgNB = RAN KNG-RAN*",
                flag(ue.chain.kgnb().to_hex() == ran.to_hex()),
            );
            Ok(r)
        }
        MobilityCommand::Register(a) => {
            let (enc, int) = algs(&a.enc, &a.int)?;
            let ctx = NasContext {
                kamf: Kamf::new(h(&a.kamf, "KAMF", "--kamf")?),
                ngksi: ngksi(0, "")?,
                ul_count: 0,
                dl_count: 0,
                enc,
                int,
            };
            let req = count(&a.request_ul_count, "--request-ul-count")?;
            let smc = count(&a.smc_ul_count, "--smc-ul-count")?;
            let t = source_amf_registration(&ctx, req, true);
            let target = target_amf_registration(&t, enc, int, 0, 0);
            let ue = ctx.horizontal(req, enc, int);
            let chain = ue.as_chain(smc);
            let keys = ue.nas_keys();
            let mut r = Report::new(
                "Mobility registration update, horizontal KAMF derivation (TS 33.501 6.9.3, A.13)",
            );
            explain_s(
                &mut r,
                explain,
                "KAMF' (A.13, idle)",
                &kamf_prime_input(MobilityKind::Idle, req),
            );
            r.field("KAMF'", ue.kamf.to_hex());
            r.field(
                "target AMF agrees",
                flag(target.kamf.to_hex() == ue.kamf.to_hex()),
            );
            r.field("KNASint", keys.int.to_hex());
            r.field("KNASenc", keys.enc.to_hex());
            r.field("new initial KgNB (NCC 0)", chain.kgnb().to_hex());
            r.field("NH (NCC 1)", chain.nh().0.to_hex());
            Ok(r)
        }
        MobilityCommand::ToEps(a) => {
            let kamf = Kamf::new(h(&a.kamf, "KAMF", "--kamf")?);
            let ng = ngksi(a.ngksi, "--ngksi")?;
            let ul = count(&a.ul_count, "--ul-count")?;
            let mut r = Report::new("5GS to EPS context mapping (TS 33.501 8.6.1, 8.3, 8.5)");
            match (&a.tau_ul_count, &a.dl_count) {
                (Some(t), None) => {
                    let m = map_to_eps_idle(&kamf, ng, count(t, "--tau-ul-count")?, ul, 0)
                        .map_err(|e| e.to_string())?;
                    explain_s(
                        &mut r,
                        explain,
                        "K'ASME (A.14.1)",
                        &kasme_prime_input(MobilityKind::Idle, count(t, "--tau-ul-count")?),
                    );
                    r.field("K'ASME (A.14.1)", m.kasme.to_hex());
                    r.field("eKSI", format!("{} (mapped)", m.eksi.value));
                }
                (None, Some(d)) => {
                    let dl = count(d, "--dl-count")?;
                    let amf = handover_to_eps(&kamf, ng, ul, dl).map_err(|e| e.to_string())?;
                    explain_s(
                        &mut r,
                        explain,
                        "K'ASME (A.14.2)",
                        &kasme_prime_input(MobilityKind::Handover, dl),
                    );
                    r.field("K'ASME (A.14.2)", amf.mapped.kasme.to_hex());
                    r.field("eKSI", format!("{} (mapped)", amf.mapped.eksi.value));
                    r.field("KeNB (A.3, UL COUNT 2^32-1)", amf.kenb.to_hex());
                    r.field("NH", amf.nh.to_hex());
                    r.field("NCC", amf.ncc.to_string());
                    r.field(
                        "N1 mode to S1 mode container",
                        hex::encode(&amf.container.to_bytes()),
                    );
                    r.field("AMF DL COUNT after", amf.amf_dl_count_after.to_string());
                    if let Some(stored) = &a.ue_stored_dl_count {
                        let ue = ue_handover_to_eps(
                            &kamf,
                            ng,
                            ul,
                            count(stored, "--ue-stored-dl-count")?,
                            N1ToS1Container::new(dl),
                        )
                        .map_err(|e| e.to_string())?;
                        r.field("UE: estimated DL COUNT", ue.mapped.dl_count.to_string());
                        r.field("UE K'ASME", ue.mapped.kasme.to_hex());
                        r.field(
                            "UE agrees",
                            flag(ue.mapped.kasme.to_hex() == amf.mapped.kasme.to_hex()),
                        );
                    }
                }
                _ => return Err("give --tau-ul-count (idle) or --dl-count (handover)".into()),
            }
            Ok(r)
        }
        MobilityCommand::To5g(a) => {
            let kasme = Kasme::new(h(&a.kasme, "KASME", "--kasme")?);
            let eksi =
                NgKsi::new(a.eksi, KeySetType::Native).map_err(|e| format!("--eksi: {e}"))?;
            let (enc, int) = algs(&a.enc, &a.int)?;
            let mut r = Report::new("EPS to 5GS context mapping (TS 33.501 8.6.2, 8.2, 8.4)");
            match (&a.tau_ul_count, &a.nh) {
                (Some(t), None) => {
                    let m = map_to_5g_idle(&kasme, eksi, count(t, "--tau-ul-count")?)
                        .map_err(|e| e.to_string())?;
                    explain_s(
                        &mut r,
                        explain,
                        "KAMF' (A.15.1)",
                        &kamf_from_kasme_idle_input(count(t, "--tau-ul-count")?),
                    );
                    r.field("KAMF' (A.15.1)", m.kamf.to_hex());
                    r.field("ngKSI", format!("{} (mapped)", m.ngksi.value));
                }
                (None, Some(nh)) => {
                    let nh = EpsNh::new(h(nh, "NH", "--nh")?);
                    let ncc = a.ncc.ok_or("--nh needs --ncc")?;
                    let amf = handover_to_5g(&kasme, eksi, &nh, ncc).map_err(|e| e.to_string())?;
                    let c = amf.container(enc, int).map_err(|e| e.to_string())?;
                    explain_s(
                        &mut r,
                        explain,
                        "KAMF' (A.15.2)",
                        &kamf_from_kasme_handover_input(nh.expose()),
                    );
                    r.field("KAMF' (A.15.2)", amf.mapped.kamf.to_hex());
                    r.field("ngKSI", format!("{} (mapped)", amf.mapped.ngksi.value));
                    r.field(
                        "temporary KgNB = {NH, NCC 0}",
                        amf.temporary_kgnb().to_hex(),
                    );
                    r.field("next NH (NCC 1)", amf.chain.nh().0.to_hex());
                    r.field("S1 mode to N1 mode container", hex::encode(&c.to_bytes()));
                    if let Some(ul) = &a.eps_chain_ul_count {
                        // the UE rebuilds the NH chain of the EPS context (KeNB from this uplink COUNT) up to the container's NCC
                        let mut chain =
                            EpsChain::new(kasme.clone(), count(ul, "--eps-chain-ul-count")?);
                        let ue = ue_handover_to_5g(&kasme, eksi, &mut chain, &c.to_bytes())
                            .map_err(|e| e.to_string())?;
                        r.field("UE: container MAC", "ok");
                        r.field(
                            "UE: KAMF' agrees",
                            flag(ue.mapped.kamf.to_hex() == amf.mapped.kamf.to_hex()),
                        );
                    }
                }
                _ => return Err("give --tau-ul-count (idle) or --nh with --ncc (handover)".into()),
            }
            Ok(r)
        }
        MobilityCommand::Container(a) => {
            let value = hex::decode(&a.value).map_err(|e| format!("--value: {e}"))?;
            let key = a
                .knas_int
                .as_deref()
                .map(|k| h::<16>(k, "KNASint", "--knas-int").map(KnasInt::new))
                .transpose()?;
            let mut r = Report::new("NAS transparent container (TS 24.501 9.11.2.6 / 9.11.2.9)");
            let verified = match a.kind {
                ContainerKind::Intra => {
                    let c = IntraN1Container::parse(&value).map_err(|e| e.to_string())?;
                    r.field("MAC", hex::encode(&c.mac));
                    r.field("ciphering algorithm", c.enc.nr_name());
                    r.field("integrity algorithm", c.int.nr_name());
                    r.field("K_AMF_change_flag", flag(c.key_amf_change));
                    r.field("ngKSI", format!("{} ({:?})", c.ngksi.value, c.ngksi.ty));
                    r.field("sequence number", c.sn.to_string());
                    key.map(|k| c.verify(&k))
                }
                ContainerKind::S1ToN1 => {
                    let c = S1ToN1Container::parse(&value).map_err(|e| e.to_string())?;
                    r.field("MAC", hex::encode(&c.mac));
                    r.field("ciphering algorithm", c.enc.nr_name());
                    r.field("integrity algorithm", c.int.nr_name());
                    r.field("NCC", c.ncc.to_string());
                    r.field("ngKSI", format!("{} ({:?})", c.ngksi.value, c.ngksi.ty));
                    key.map(|k| S1ToN1Container::verify_bytes(&value, &k))
                }
            };
            match verified {
                Some(Ok(())) => {
                    r.field("NAS MAC", "ok");
                    Ok(r)
                }
                Some(Err(e)) => Err(format!("NAS MAC check: {e}")),
                None => Ok(r),
            }
        }
    }
}
