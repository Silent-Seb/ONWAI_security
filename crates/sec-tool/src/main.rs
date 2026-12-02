//! `onwai-sec`: command-line verification tool for the 3GPP 4G/5G security functions.
//!
//! Every subcommand takes explicit inputs, prints the result and, with `--explain`, the intermediate values (for the KDF
//! the exact string S), so a mismatch with another implementation can be traced to one input. `--json` prints one JSON
//! object. Exit codes: 0 success, 1 invalid input or failed check, 2 usage error (clap).
#![forbid(unsafe_code)]

mod cmd;
mod out;

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "onwai-sec",
    version,
    about = "Verification tool for the 3GPP 4G/5G security functions"
)]
struct Cli {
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
enum Command {
    /// The raw 3GPP KDF of TS 33.220 Annex B.2.0.
    Kdf(cmd::kdf::KdfArgs),
    /// MILENAGE f1, f1*, f2, f3, f4, f5, f5* and OPc (TS 35.206).
    Milenage(cmd::milenage::MilenageArgs),
    /// TUAK f1, f1*, f2, f3, f4, f5, f5* and TOPc (TS 35.231).
    Tuak(cmd::tuak::TuakArgs),
    /// Authentication vectors, AUTN checks, AUTS and re-synchronisation (TS 33.102 §6.3).
    #[command(subcommand)]
    Aka(cmd::aka::AkaCommand),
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

fn main() {
    let cli = Cli::parse();
    let result = match &cli.command {
        Command::Kdf(a) => cmd::kdf::run(a, cli.explain),
        Command::Milenage(a) => cmd::milenage::run(a, cli.explain),
        Command::Tuak(a) => cmd::tuak::run(a, cli.explain),
        Command::Aka(c) => cmd::aka::run(c),
        Command::Eps(c) => cmd::eps::run(c, cli.explain),
        Command::G5(c) => cmd::g5::run(c, cli.explain),
        Command::Eap(c) => cmd::eap::run(c, cli.explain),
        Command::Mobility(c) => cmd::mobility::run(c, cli.explain),
        Command::N3gpp(c) => cmd::n3gpp::run(c, cli.explain),
        Command::Nas(c) => cmd::nas::run(c, cli.explain),
        Command::Suci(c) => cmd::suci::run(c, cli.explain),
        Command::Selftest(a) => cmd::selftest::run(a, cli.explain),
        Command::Chain(a) => cmd::eps::run_chain(a, cli.explain),
        Command::Cipher(a) => cmd::cipher::run_cipher(a, cli.explain),
        Command::Mac(a) => cmd::cipher::run_mac(a, cli.explain),
    };
    match result {
        Ok(report) => {
            println!("{}", report.render(cli.json).trim_end());
            if report.failed() {
                std::process::exit(1);
            }
        }
        Err(e) => {
            eprintln!("onwai-sec: {e}");
            std::process::exit(1);
        }
    }
}
