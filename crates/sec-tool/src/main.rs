//! `onwai-sec`: command-line verification tool for the 3GPP 4G/5G security functions. The commands live in the library
//! ([`sec_tool::cli`]) so that the browser calculator runs the same code.
#![forbid(unsafe_code)]

fn main() {
    let outcome = sec_tool::cli::run(std::env::args_os());
    print!("{}", outcome.stdout);
    eprint!("{}", outcome.stderr);
    std::process::exit(outcome.code);
}
