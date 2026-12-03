//! `onwai-sec sor-upu …`: the SOR and UE parameters update transparent containers (TS 24.501 9.11.3.51, 9.11.3.53A) with the
//! protection of TS 33.501 6.14, 6.15 and Annex A.17 to A.20: build a container from KAUSF and CounterSOR / CounterUPU, or decode one
//! and check its MAC.

use clap::{Args, Subcommand, ValueEnum};
use sec_5gs::{
    annex_a::{sor_mac_iausf, sor_mac_iue, upu_mac_iausf, upu_mac_iue},
    keys::Kausf,
    ue_containers::{
        DataSet, ListType, SorDl, SorHeaderDl, SorUl, UpuDl, UpuHeaderDl, UpuUl, parse_data_sets,
    },
};
use sec_core::hex;

use super::eps::h;
use crate::out::Report;

/// SOR / UPU container commands.
#[derive(Debug, Subcommand)]
pub enum SorUpuCommand {
    /// Builds a network-to-UE SOR transparent container with SoR-MAC-IAUSF (A.17) and shows the expected SoR-XMAC-IUE (A.18).
    SorBuild(SorBuildArgs),
    /// Decodes a SOR transparent container (either direction) and, with --kausf, checks its MAC.
    SorDecode(DecodeArgs),
    /// Builds a network-to-UE UE parameters update transparent container with UPU-MAC-IAUSF (A.19) and the expected UPU-XMAC-IUE (A.20).
    UpuBuild(UpuBuildArgs),
    /// Decodes a UE parameters update transparent container (either direction) and, with --kausf, checks its MAC.
    UpuDecode(DecodeArgs),
}

/// The type of the list in a SOR container.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ListArg {
    /// A "PLMN ID and access technology list" (list type 1).
    Plmn,
    /// A secured packet (list type 0).
    Secured,
}

/// `sor-upu sor-build` arguments.
#[derive(Debug, Args)]
pub struct SorBuildArgs {
    /// KAUSF, 32 octets hex.
    #[arg(long)]
    kausf: String,
    /// CounterSOR (1..=65535).
    #[arg(long)]
    counter: u16,
    /// The list type.
    #[arg(long, value_enum, default_value = "plmn")]
    list_type: ListArg,
    /// List indication: a list is provided.
    #[arg(long)]
    list_indication: bool,
    /// Ask the UE for an acknowledgement.
    #[arg(long)]
    ack: bool,
    /// Additional parameters follow the list (list type PLMN only).
    #[arg(long)]
    additional_parameters: bool,
    /// The octets beyond octet 22 (the list, the secured packet, or the additional parameters), hex; omit when there are none.
    #[arg(long)]
    data: Option<String>,
    /// IEI to put in front of the length (hex, for example 73 in the REGISTRATION ACCEPT); omit for none.
    #[arg(long)]
    iei: Option<String>,
}

/// `sor-upu upu-build` arguments.
#[derive(Debug, Args)]
pub struct UpuBuildArgs {
    /// KAUSF, 32 octets hex.
    #[arg(long)]
    kausf: String,
    /// CounterUPU (1..=65535).
    #[arg(long)]
    counter: u16,
    /// Ask the UE for an acknowledgement.
    #[arg(long)]
    ack: bool,
    /// Ask the UE to re-register.
    #[arg(long)]
    reregistration: bool,
    /// A data set as `TYPE:VALUEHEX` (type 1 routing indicator, 2 default configured NSSAI, 3 disaster roaming, 4 ME routing indicator,
    /// 5 protected header information); repeatable, in order.
    #[arg(long = "data-set")]
    data_sets: Vec<String>,
    /// IEI to put in front of the length (hex); omit for none.
    #[arg(long)]
    iei: Option<String>,
}

/// `sor-upu sor-decode` and `upu-decode` arguments.
#[derive(Debug, Args)]
pub struct DecodeArgs {
    /// The information element as sent: the IEI if there is one, two octets of length, the contents; hex.
    #[arg(long)]
    ie: String,
    /// The IEI at the front of --ie, hex; omit when --ie starts with the length.
    #[arg(long)]
    iei: Option<String>,
    /// KAUSF, 32 octets hex: checks SoR-MAC-IAUSF / UPU-MAC-IAUSF (network to UE) or SoR-MAC-IUE / UPU-MAC-IUE (acknowledgement).
    #[arg(long)]
    kausf: Option<String>,
    /// CounterSOR / CounterUPU the acknowledgement was made with (the acknowledgement does not carry it).
    #[arg(long)]
    counter: Option<u16>,
}

fn iei(v: &Option<String>) -> Result<Option<u8>, String> {
    v.as_deref()
        .map(|t| h::<1>(t, "IEI", "--iei").map(|b| b[0]))
        .transpose()
}

fn kausf(t: &str) -> Result<Kausf, String> {
    Ok(Kausf::new(h(t, "KAUSF", "--kausf")?))
}

fn yes(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

fn check(r: &mut Report, what: &str, ok: bool) {
    r.field(what, if ok { "OK" } else { "FAILED" });
    if !ok {
        r.mark_failed();
    }
}

pub fn run(c: &SorUpuCommand, explain: bool) -> Result<Report, String> {
    match c {
        SorUpuCommand::SorBuild(a) => {
            let k = kausf(&a.kausf)?;
            let list_type = match a.list_type {
                ListArg::Plmn => ListType::PlmnList,
                ListArg::Secured => ListType::SecuredPacket,
            };
            let header =
                SorHeaderDl::new(a.list_indication, list_type, a.ack, a.additional_parameters)
                    .map_err(|e| e.to_string())?;
            let data = a
                .data
                .as_deref()
                .map(|t| hex::decode(t).map_err(|e| format!("--data: {e}")))
                .transpose()?;
            let (c, xmac) = SorDl::build(&k, header, a.counter, data).map_err(|e| e.to_string())?;
            let mut r =
                Report::new("SOR transparent container, network to UE (TS 24.501 9.11.3.51)");
            r.field("SOR header", format!("{:02x}", header.octet()));
            r.field("CounterSOR", a.counter.to_string());
            r.field("SoR-MAC-IAUSF", c.mac.to_hex());
            r.field("expected SoR-XMAC-IUE", xmac.to_hex());
            r.field("contents", hex::encode(&c.contents()));
            r.field(
                "information element",
                hex::encode(&c.to_ie(iei(&a.iei)?).map_err(|e| e.to_string())?),
            );
            Ok(r)
        }
        SorUpuCommand::SorDecode(a) => {
            let ie = hex::decode(&a.ie).map_err(|e| format!("--ie: {e}"))?;
            let iei = iei(&a.iei)?;
            let octet = {
                let body = if iei.is_some() {
                    ie.get(1..)
                } else {
                    Some(&ie[..])
                };
                body.and_then(|b| b.get(2))
                    .copied()
                    .ok_or("--ie: too short")?
            };
            let mut r = Report::new("SOR transparent container (TS 24.501 9.11.3.51)");
            if octet & 1 == 0 {
                let c = SorDl::parse_ie(&ie, iei).map_err(|e| e.to_string())?;
                r.field("direction", "network to UE (SOR data type 0)");
                r.field("list indication", yes(c.header.list_indication()));
                r.field("list type", format!("{:?}", c.header.list_type()));
                r.field("acknowledgement requested", yes(c.header.ack_requested()));
                r.field(
                    "additional parameters",
                    yes(c.header.additional_parameters()),
                );
                r.field("CounterSOR", c.counter.to_string());
                r.field("SoR-MAC-IAUSF", c.mac.to_hex());
                if let Some(d) = &c.data {
                    r.field("data beyond octet 22", hex::encode(d));
                }
                if let Some(l) = c.plmn_list() {
                    for (i, (plmn, act)) in l.iter().enumerate() {
                        r.field(
                            format!("PLMN ID and access technology {}", i + 1),
                            format!("{} {}", hex::encode(plmn), hex::encode(act)),
                        );
                    }
                }
                match c.additional() {
                    Ok(Some(a)) => describe_additional(&mut r, &a),
                    Ok(None) => {}
                    Err(e) => {
                        r.field("additional parameters", format!("not decoded: {e}"));
                    }
                }
                if let Some(t) = &a.kausf {
                    let k = kausf(t)?;
                    let want = sor_mac_iausf(&k, &[c.header.octet()], c.counter, c.data.as_deref());
                    check(&mut r, "SoR-MAC-IAUSF check", want == c.mac);
                    r.field(
                        "SoR-MAC-IUE for the acknowledgement",
                        sor_mac_iue(&k, c.counter).to_hex(),
                    );
                    if explain {
                        r.field(
                            "MAC covers",
                            "SoR header, CounterSOR, data beyond octet 22 (A.17)",
                        );
                    }
                }
            } else {
                let c = SorUl::parse_ie(&ie, iei).map_err(|e| e.to_string())?;
                r.field(
                    "direction",
                    "UE to network, acknowledgement (SOR data type 1)",
                );
                r.field("ME supports SOR-CMCI", yes(c.header.sor_cmci()));
                r.field("ME supports SOR-SNPN-SI", yes(c.header.sor_snpn_si()));
                r.field("ME supports SOR-SNPN-SI-LS", yes(c.header.sor_snpn_si_ls()));
                r.field("SoR-MAC-IUE", c.mac.to_hex());
                if let (Some(t), Some(n)) = (&a.kausf, a.counter) {
                    check(
                        &mut r,
                        "SoR-MAC-IUE check",
                        c.matches(&sor_mac_iue(&kausf(t)?, n)),
                    );
                } else if a.kausf.is_some() {
                    return Err("--kausf needs --counter for an acknowledgement".into());
                }
            }
            Ok(r)
        }
        SorUpuCommand::UpuBuild(a) => {
            let k = kausf(&a.kausf)?;
            let sets = a
                .data_sets
                .iter()
                .map(|s| {
                    let (ty, value) = s
                        .split_once(':')
                        .ok_or("--data-set: expected TYPE:VALUEHEX")?;
                    Ok(DataSet {
                        ty: ty
                            .trim()
                            .parse::<u8>()
                            .map_err(|_| "--data-set: type is a number 0..=15".to_owned())?,
                        value: hex::decode(value).map_err(|e| format!("--data-set: {e}"))?,
                    })
                })
                .collect::<Result<Vec<_>, String>>()?;
            let header = UpuHeaderDl::new(a.ack, a.reregistration);
            let (c, xmac) =
                UpuDl::build(&k, header, a.counter, &sets).map_err(|e| e.to_string())?;
            let mut r = Report::new(
                "UE parameters update transparent container, network to UE (TS 24.501 9.11.3.53A)",
            );
            r.field(
                "UE parameters update header",
                format!("{:02x}", header.octet()),
            );
            r.field("CounterUPU", a.counter.to_string());
            r.field("UPU-MAC-IAUSF", c.mac.to_hex());
            r.field("expected UPU-XMAC-IUE", xmac.to_hex());
            r.field("list", hex::encode(&c.list));
            r.field("contents", hex::encode(&c.contents()));
            r.field(
                "information element",
                hex::encode(&c.to_ie(iei(&a.iei)?).map_err(|e| e.to_string())?),
            );
            Ok(r)
        }
        SorUpuCommand::UpuDecode(a) => {
            let ie = hex::decode(&a.ie).map_err(|e| format!("--ie: {e}"))?;
            let iei = iei(&a.iei)?;
            let octet = {
                let body = if iei.is_some() {
                    ie.get(1..)
                } else {
                    Some(&ie[..])
                };
                body.and_then(|b| b.get(2))
                    .copied()
                    .ok_or("--ie: too short")?
            };
            let mut r =
                Report::new("UE parameters update transparent container (TS 24.501 9.11.3.53A)");
            if octet & 1 == 0 {
                let c = UpuDl::parse_ie(&ie, iei).map_err(|e| e.to_string())?;
                r.field("direction", "network to UE (UPU data type 0)");
                r.field("acknowledgement requested", yes(c.header.ack_requested()));
                r.field("re-registration requested", yes(c.header.reregistration()));
                r.field("CounterUPU", c.counter.to_string());
                r.field("UPU-MAC-IAUSF", c.mac.to_hex());
                for (i, s) in parse_data_sets(&c.list)
                    .map_err(|e| e.to_string())?
                    .iter()
                    .enumerate()
                {
                    r.field(
                        format!("data set {}", i + 1),
                        format!("type {} value {}", s.ty, hex::encode(&s.value)),
                    );
                }
                if let Some(t) = &a.kausf {
                    let k = kausf(t)?;
                    check(
                        &mut r,
                        "UPU-MAC-IAUSF check",
                        upu_mac_iausf(&k, &c.list, c.counter) == c.mac,
                    );
                    r.field(
                        "UPU-MAC-IUE for the acknowledgement",
                        upu_mac_iue(&k, c.counter).to_hex(),
                    );
                }
            } else {
                let c = UpuUl::parse_ie(&ie, iei).map_err(|e| e.to_string())?;
                r.field(
                    "direction",
                    "UE to network, acknowledgement (UPU data type 1)",
                );
                r.field(
                    "header protection supported (UHP)",
                    yes(c.header_protection),
                );
                r.field("UPU-MAC-IUE", c.mac.to_hex());
                if let (Some(t), Some(n)) = (&a.kausf, a.counter) {
                    check(
                        &mut r,
                        "UPU-MAC-IUE check",
                        c.matches(&upu_mac_iue(&kausf(t)?, n)),
                    );
                } else if a.kausf.is_some() {
                    return Err("--kausf needs --counter for an acknowledgement".into());
                }
            }
            Ok(r)
        }
    }
}

/// The additional parameters of a SOR container, one line per field.
fn describe_additional(r: &mut Report, a: &sec_5gs::sor_additional::SorAdditional) {
    r.field("store SOR-CMCI in the ME", yes(a.store_cmci));
    match &a.cmci {
        Some(c) => {
            for (i, rule) in c.rules.iter().enumerate() {
                r.field(
                    format!("SOR-CMCI rule {}", i + 1),
                    format!(
                        "Tsor-cm {:#04x}, {} ({:#04x}), value {}",
                        rule.timer,
                        rule.criterion_name().unwrap_or("spare, ignored"),
                        rule.criterion_type,
                        hex::encode(&rule.criterion_value)
                    ),
                );
            }
        }
        None => {
            r.field("SOR-CMCI", "absent");
        }
    }
    match &a.snpn_si {
        Some(s) => {
            r.field(
                "SOR-SNPN-SI preferred SNPNs",
                s.preferred_snpns.as_ref().map_or("absent".to_owned(), |l| {
                    l.iter()
                        .map(|n| hex::encode(n))
                        .collect::<Vec<_>>()
                        .join(" ")
                }),
            );
            r.field(
                "SOR-SNPN-SI GINs",
                s.gins
                    .as_ref()
                    .map_or("absent".to_owned(), |g| hex::encode(g)),
            );
        }
        None => {
            r.field(
                "SOR-SNPN-SI",
                "none provided (no change of the stored one needed)",
            );
        }
    }
    if let Some(s) = &a.snpn_si_ls {
        r.field(
            "SOR-SNPN-SI-LS SNPN info entries",
            s.preferred_snpns
                .as_ref()
                .map_or("absent".to_owned(), |l| l.len().to_string()),
        );
        r.field(
            "SOR-SNPN-SI-LS GINs",
            s.gins
                .as_ref()
                .map_or("absent".to_owned(), |g| hex::encode(g)),
        );
    }
}
