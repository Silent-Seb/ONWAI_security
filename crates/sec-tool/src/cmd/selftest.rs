//! `onwai-sec selftest`: the conformance table of every committed known-answer vector.

use clap::Args;
use sec_tool::selftest::{self, Outcome, SUITES, Suite};
use serde_json::json;

use crate::out::Report;

/// `selftest` arguments.
#[derive(Debug, Args)]
pub struct SelftestArgs {
    /// Run only this suite (repeatable). Names: kdf, milenage, tuak, ciphers, eps, 5gs, eap-rfc, eap, suci-spec, suci, mobility, n3gpp, nas.
    #[arg(long = "suite")]
    suites: Vec<String>,
    /// List the suites and what each checks, without running them.
    #[arg(long)]
    list: bool,
}

fn summary(s: &Suite) -> String {
    let mut t = format!("{} pass", s.passed());
    if s.failed() > 0 {
        t.push_str(&format!(", {} FAIL", s.failed()));
    }
    if s.skipped() > 0 {
        t.push_str(&format!(", {} skipped", s.skipped()));
    }
    t
}

/// Runs the self test. With failures the report is marked failed (exit code 1).
pub fn run(a: &SelftestArgs, explain: bool) -> Result<Report, String> {
    if a.list {
        let mut r = Report::new("Self-test suites");
        for n in SUITES {
            let s = selftest::run_suite(n).ok_or("suite")?;
            r.field(s.name, format!("{} [{}]", s.what, s.source));
        }
        return Ok(r);
    }
    let names: Vec<&str> = if a.suites.is_empty() {
        SUITES.to_vec()
    } else {
        for n in &a.suites {
            if !SUITES.contains(&n.as_str()) {
                return Err(format!("unknown suite {n:?}; known: {}", SUITES.join(", ")));
            }
        }
        a.suites.iter().map(String::as_str).collect()
    };
    let suites: Vec<Suite> = names
        .iter()
        .filter_map(|n| selftest::run_suite(n))
        .collect();
    let (mut pass, mut fail, mut skip) = (0, 0, 0);
    let mut r = Report::new("onwai-sec self-test: known-answer vectors through the public API");
    let mut json_suites = serde_json::Map::new();
    for s in &suites {
        pass += s.passed();
        fail += s.failed();
        skip += s.skipped();
        r.field(
            s.name,
            format!("{:<28} {}  [{}]", summary(s), s.what, s.source),
        );
        json_suites.insert(
            s.name.to_owned(),
            json!({
                "what": s.what, "source": s.source, "pass": s.passed(), "fail": s.failed(), "skipped": s.skipped(),
            }),
        );
        for c in &s.checks {
            match &c.outcome {
                Outcome::Fail(m) => {
                    r.field(format!("FAIL {}", s.name), format!("{}: {m}", c.id));
                }
                Outcome::Skip(why) if explain => {
                    r.field(format!("skipped {}", s.name), format!("{}: {why}", c.id));
                }
                Outcome::Pass if explain => {
                    r.field(format!("ok {}", s.name), c.id.clone());
                }
                _ => {}
            }
        }
    }
    r.field("total", format!("{pass} pass, {fail} fail, {skip} skipped"));
    r.json_value("suites", serde_json::Value::Object(json_suites));
    r.json_value(
        "counts",
        json!({ "pass": pass, "fail": fail, "skipped": skip }),
    );
    if fail > 0 {
        r.mark_failed();
    }
    Ok(r)
}
