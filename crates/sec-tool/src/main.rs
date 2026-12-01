//! `onwai-sec`: command-line verification tool. Scaffold only; subcommands arrive with each README step.
#![forbid(unsafe_code)]

fn main() {
    eprintln!(
        "onwai-sec {}: no subcommands yet (see README checklist)",
        env!("CARGO_PKG_VERSION")
    );
    std::process::exit(2);
}
