//! Robustness of every command: hostile option values must give an error exit code, never a panic.
//!
//! The commands and options come from `sec_tool::cli::describe()` (the same data the web page builds its forms from), so a command added
//! later is covered without touching this file. Each leaf command is run many times with required options filled from a list of nasty
//! values (wrong lengths, non-hex, huge or negative numbers, empty strings) mixed with plausible ones. The tool runs inside `catch_unwind`
//! (as it does in the browser); a panic fails the test and prints the command line.

use std::panic::{AssertUnwindSafe, catch_unwind};

use serde_json::Value;

struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

fn hex(rng: &mut Lcg, octets: usize) -> String {
    (0..octets)
        .map(|_| format!("{:02x}", rng.next() as u8))
        .collect()
}

fn value(rng: &mut Lcg, id: &str, choices: &[String]) -> String {
    if !choices.is_empty() && rng.below(10) != 0 {
        return choices[rng.below(choices.len())].clone();
    }
    // options that name files: never touch the file system beyond a path that does not exist
    if matches!(
        id,
        "input" | "in" | "out" | "output" | "keys" | "file" | "key_file" | "keys_file"
    ) {
        return "/nonexistent-dir/x".into();
    }
    // mostly hex strings of the sizes the commands use (keys 16 and 32, SQN 6, AMF 2, ...), sometimes something nasty
    const SIZES: [usize; 15] = [1, 2, 3, 4, 5, 6, 8, 10, 14, 15, 16, 17, 32, 33, 64];
    match rng.below(24) {
        0 => String::new(),
        1 => "zz".into(),
        2 => "0x".into(),
        3 => "-1".into(),
        4 => "99999999999999999999".into(),
        5 => "4294967296".into(),
        6 => "255".into(),
        7 => "0".into(),
        8 => "ffffffff".into(),
        9 => "é€".into(),
        10 => hex(rng, 200),
        _ => {
            let n = SIZES[rng.below(SIZES.len())];
            hex(rng, n)
        }
    }
}

fn leaves<'a>(commands: &'a [Value], out: &mut Vec<&'a Value>) {
    for c in commands {
        let subs = c["subcommands"].as_array().unwrap();
        if subs.is_empty() {
            out.push(c);
        } else {
            leaves(subs, out);
        }
    }
}

#[test]
fn no_command_panics_on_hostile_values() {
    let d = sec_tool::cli::describe();
    let mut all = Vec::new();
    leaves(d["commands"].as_array().unwrap(), &mut all);
    assert!(all.len() > 40, "{} leaf commands", all.len());
    let mut rng = Lcg(0x5EC_2026);
    let mut runs = 0;
    for cmd in all {
        let path: Vec<String> = cmd["path"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p.as_str().unwrap().to_owned())
            .collect();
        // selftest runs everything and `pcap` reads files: covered by their own tests
        if path[0] == "selftest" || path[0] == "pcap" {
            continue;
        }
        for _ in 0..runs_per_command() {
            let mut argv: Vec<String> = vec!["onwai-sec".into()];
            if rng.below(4) == 0 {
                argv.push("--explain".into());
            }
            if rng.below(4) == 0 {
                argv.push("--json".into());
            }
            argv.extend(path.iter().cloned());
            let mut positional = Vec::new();
            for a in cmd["args"].as_array().unwrap() {
                let id = a["id"].as_str().unwrap();
                let required = a["required"].as_bool().unwrap();
                if !required && rng.below(10) >= 4 {
                    continue;
                }
                let choices: Vec<String> = a["choices"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|c| c.as_str().unwrap().to_owned())
                    .collect();
                if a["flag"].as_bool().unwrap() {
                    if let Some(l) = a["long"].as_str() {
                        argv.push(format!("--{l}"));
                    }
                    continue;
                }
                let times = if a["multiple"].as_bool().unwrap() {
                    1 + rng.below(3)
                } else {
                    1
                };
                for _ in 0..times {
                    let v = value(&mut rng, id, &choices);
                    match a["long"].as_str() {
                        Some(l) => {
                            argv.push(format!("--{l}"));
                            argv.push(v);
                        }
                        None => positional.push(v),
                    }
                }
            }
            argv.extend(positional);
            let shown = argv.clone();
            if std::env::var_os("ROBUST_TRACE").is_some() {
                eprintln!("{shown:?}");
            }
            let r = catch_unwind(AssertUnwindSafe(|| sec_tool::cli::run(argv)));
            let outcome = r.unwrap_or_else(|_| panic!("panic running: {shown:?}"));
            assert!(outcome.code <= 2, "{shown:?}: exit code {}", outcome.code);
            runs += 1;
        }
    }
    assert!(runs > 2000, "{runs} runs");
}

/// 60 runs per command by default; `ROBUST_RUNS=2000` for a long search.
fn runs_per_command() -> usize {
    std::env::var("ROBUST_RUNS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(60)
}
