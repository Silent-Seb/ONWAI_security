//! The command line of `onwai-sec` as a library function.
//!
//! [`run`] takes the arguments (program name first) and returns what the binary would print and exit with, so the browser calculator
//! (`sec-web`) calls exactly the code the command line runs. [`describe`] lists every command with its options for building forms.
//!
//! Every subcommand takes explicit inputs, prints the result and, with `--explain`, the intermediate values (for the KDF
//! the exact string S), so a mismatch with another implementation can be traced to one input. `--json` prints one JSON
//! object. Exit codes: 0 success, 1 invalid input or failed check, 2 usage error (clap).

use std::ffi::OsString;

use clap::{ArgAction, CommandFactory, Parser, Subcommand};
use serde_json::{Value, json};

use crate::cmd;

#[derive(Debug, Parser)]
#[command(
    name = "onwai-sec",
    version,
    about = "Verification tool for the 3GPP 4G/5G security functions"
)]
pub struct Cli {
    /// Print the output as one JSON object.
    #[arg(long, global = true)]
    json: bool,
    /// Show the intermediate values (for example the KDF string S).
    #[arg(long, global = true)]
    explain: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// The raw 3GPP KDF of TS 33.220 Annex B.2.0.
    Kdf(cmd::kdf::KdfArgs),
    /// MILENAGE f1, f1*, f2, f3, f4, f5, f5* and OPc (TS 35.206).
    Milenage(cmd::milenage::MilenageArgs),
    /// TUAK f1, f1*, f2, f3, f4, f5, f5* and TOPc (TS 35.231).
    Tuak(cmd::tuak::TuakArgs),
    /// Authentication vectors, AUTN checks, AUTS and re-synchronisation (TS 33.102 §6.3).
    #[command(subcommand)]
    Aka(cmd::aka::AkaCommand),
    /// AKMA (TS 33.535): KAKMA, A-TID and the A-KID from KAUSF, KAF per application function.
    #[command(subcommand)]
    Akma(cmd::akma::AkmaCommand),
    /// 4G key derivations of TS 33.401 Annex A (KASME, KeNB, NH, KeNB*, algorithm keys, mobility keys).
    #[command(subcommand)]
    Eps(cmd::eps::EpsCommand),
    /// 5G key derivations of TS 33.501 Annex A (KAUSF, RES*, KSEAF, KAMF, NAS and AS keys, KgNB, NH, mobility, SoR/UPU, N3GPP keys).
    #[command(name = "5g", subcommand)]
    G5(cmd::g5::G5Command),
    /// EAP-AKA' (RFC 5448): keys, packet decoding with AT_MAC check, a whole exchange, KAUSF from EMSK, WLCP key, emergency MSK.
    #[command(name = "eap", subcommand)]
    Eap(cmd::eap::EapCommand),
    /// Key handling of 5GS mobility and EPS interworking: N2 handover, registration update, context mapping, NAS containers (TS 33.501 6.9, 8.x).
    #[command(subcommand)]
    Mobility(cmd::mobility::MobilityCommand),
    /// Non-3GPP access (TS 33.501 clauses 7, 7A, 7B): KN3IWF, KTNGF, KTWIF, KWAGF, KTIPSec, KTNAP, KFT, the IKEv2 AUTH value, EAP-5G envelope.
    #[command(subcommand)]
    N3gpp(cmd::n3gpp::N3gppCommand),
    /// Security protected NAS messages: decode the header, verify the MAC and decipher, or build one (4G and 5G).
    #[command(subcommand)]
    Nas(cmd::nas::NasCommand),
    /// NAS in the NGAP messages of a capture: verify, decipher and write a plain copy for Wireshark (built with the `pcap-ngap` feature).
    #[cfg(feature = "pcap-ngap")]
    #[command(subcommand)]
    Pcap(cmd::pcap::PcapCommand),
    /// SOR and UE parameters update transparent containers (TS 24.501 9.11.3.51, 9.11.3.53A) with their MACs (TS 33.501 A.17-A.20): build or decode.
    #[command(name = "sor-upu", subcommand)]
    SorUpu(cmd::sor_upu::SorUpuCommand),
    /// SUCI concealment and de-concealment: null scheme and ECIES profiles A and B (TS 33.501 clause 6.12, Annex C).
    #[command(subcommand)]
    Suci(cmd::suci::SuciCommand),
    /// Runs every committed known-answer vector (specification test data and independent oracles) and prints a conformance table; exit code 1 on any failure.
    Selftest(cmd::selftest::SelftestArgs),
    /// The whole key chain from K to the radio keys with the network and UE sides compared.
    Chain(cmd::eps::ChainArgs),
    /// Ciphering: 128-EEA/NEA 0-3 (TS 33.401 B.1, TS 33.501 D.2).
    Cipher(cmd::cipher::CipherArgs),
    /// 32-bit integrity MAC: 128-EIA/NIA 0-3 (TS 33.401 B.2, TS 33.501 D.3).
    Mac(cmd::cipher::MacArgs),
}

/// What a run printed and the exit code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// 0 success, 1 invalid input or failed check, 2 usage error.
    pub code: i32,
    /// Standard output.
    pub stdout: String,
    /// Standard error.
    pub stderr: String,
}

/// Runs the tool. `args[0]` is the program name.
pub fn run<I, T>(args: I) -> Outcome
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = match Cli::try_parse_from(args) {
        Ok(c) => c,
        Err(e) => {
            let text = e.render().to_string();
            return if e.use_stderr() {
                Outcome {
                    code: e.exit_code(),
                    stdout: String::new(),
                    stderr: text,
                }
            } else {
                Outcome {
                    code: 0,
                    stdout: text,
                    stderr: String::new(),
                }
            };
        }
    };
    let result = match &cli.command {
        Command::Kdf(a) => cmd::kdf::run(a, cli.explain),
        Command::Milenage(a) => cmd::milenage::run(a, cli.explain),
        Command::Tuak(a) => cmd::tuak::run(a, cli.explain),
        Command::Aka(c) => cmd::aka::run(c),
        Command::Akma(c) => cmd::akma::run(c, cli.explain),
        Command::Eps(c) => cmd::eps::run(c, cli.explain),
        Command::G5(c) => cmd::g5::run(c, cli.explain),
        Command::Eap(c) => cmd::eap::run(c, cli.explain),
        Command::Mobility(c) => cmd::mobility::run(c, cli.explain),
        Command::N3gpp(c) => cmd::n3gpp::run(c, cli.explain),
        Command::Nas(c) => cmd::nas::run(c, cli.explain),
        Command::SorUpu(c) => cmd::sor_upu::run(c, cli.explain),
        #[cfg(feature = "pcap-ngap")]
        Command::Pcap(c) => cmd::pcap::run(c, cli.explain),
        Command::Suci(c) => cmd::suci::run(c, cli.explain),
        Command::Selftest(a) => cmd::selftest::run(a, cli.explain),
        Command::Chain(a) => cmd::eps::run_chain(a, cli.explain),
        Command::Cipher(a) => cmd::cipher::run_cipher(a, cli.explain),
        Command::Mac(a) => cmd::cipher::run_mac(a, cli.explain),
    };
    match result {
        Ok(report) => Outcome {
            code: i32::from(report.failed()),
            stdout: format!("{}\n", report.render(cli.json).trim_end()),
            stderr: String::new(),
        },
        Err(e) => Outcome {
            code: 1,
            stdout: String::new(),
            stderr: format!("onwai-sec: {e}\n"),
        },
    }
}

fn describe_command(c: &clap::Command, path: &mut Vec<String>) -> Value {
    path.push(c.get_name().to_owned());
    let args: Vec<Value> = c
        .get_arguments()
        .filter(|a| !matches!(a.get_id().as_str(), "help" | "version" | "json" | "explain"))
        .map(|a| {
            let choices: Vec<String> = a.get_possible_values().iter().map(|p| p.get_name().to_owned()).collect();
            json!({
                "id": a.get_id().as_str(),
                "long": a.get_long(),
                "help": a.get_help().map(ToString::to_string).unwrap_or_default(),
                "required": a.is_required_set(),
                "flag": matches!(a.get_action(), ArgAction::SetTrue | ArgAction::SetFalse | ArgAction::Count),
                "multiple": matches!(a.get_action(), ArgAction::Append),
                "default": a.get_default_values().first().map(|v| v.to_string_lossy().into_owned()),
                "choices": choices,
                "positional": a.is_positional(),
            })
        })
        .collect();
    let subs: Vec<Value> = c
        .get_subcommands()
        .filter(|s| s.get_name() != "help")
        .map(|s| describe_command(s, path))
        .collect();
    let v = json!({
        "name": c.get_name(),
        "path": path.clone(),
        "about": c.get_about().map(ToString::to_string).unwrap_or_default(),
        "args": args,
        "subcommands": subs,
    });
    path.pop();
    v
}

/// Every command and subcommand with its options, as JSON: `{"name", "about", "commands": [{"name", "path", "about", "args": [{"id",
/// "long", "help", "required", "flag", "multiple", "default", "choices"}], "subcommands": […]}]}`. The browser page builds its forms from it.
pub fn describe() -> Value {
    let root = Cli::command();
    let mut path = Vec::new();
    let commands: Vec<Value> = root
        .get_subcommands()
        .filter(|s| s.get_name() != "help")
        .map(|s| describe_command(s, &mut path))
        .collect();
    json!({
        "name": root.get_name(),
        "version": root.get_version().unwrap_or_default(),
        "about": root.get_about().map(ToString::to_string).unwrap_or_default(),
        "commands": commands,
    })
}
