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
}

fn main() {
    let cli = Cli::parse();
    let result = match &cli.command {
        Command::Kdf(a) => cmd::kdf::run(a, cli.explain),
        Command::Milenage(a) => cmd::milenage::run(a, cli.explain),
    };
    match result {
        Ok(report) => println!("{}", report.render(cli.json).trim_end()),
        Err(e) => {
            eprintln!("onwai-sec: {e}");
            std::process::exit(1);
        }
    }
}
