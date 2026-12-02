//! `onwai-sec selftest`: every committed known-answer vector through the public API.
//!
//! The vector files are embedded at compile time, so the binary proves itself without the repository. A vector is one of
//!
//! * **spec**: copied from a 3GPP test-data clause or an RFC appendix (TS 33.501 C.4, TS 33.401 Annex C, TS 35.207/208/233, RFC 5448 Appendix C),
//! * **oracle**: produced by an independent implementation in `tools/*.py` that shares no code with the Rust (the file says which).
//!
//! A check can pass, fail, or be **skipped** when it needs something that is not implemented. A skipped check is never counted as a
//! pass. Nothing is skipped at present (the SNOW 3G and ZUC sets ran as skipped until those algorithms were written).

use std::fmt::Debug;

mod annex;
#[cfg(feature = "pcap-ngap")]
mod capture;
mod core_suites;
mod procedures;

/// The result of one check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The value matched.
    Pass,
    /// The value did not match, or the call failed; the text says how.
    Fail(String),
    /// Not run, with the reason.
    Skip(&'static str),
}

/// One vector or scenario.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    /// A name from the vector file.
    pub id: String,
    /// What happened.
    pub outcome: Outcome,
}

/// All checks of one vector file.
#[derive(Debug, Clone)]
pub struct Suite {
    /// Short name, used as the table row and for `--suite`.
    pub name: &'static str,
    /// What the suite checks.
    pub what: &'static str,
    /// Where the data comes from: `spec` or `oracle`, with the clause or the script.
    pub source: &'static str,
    /// The checks.
    pub checks: Vec<Check>,
}

impl Suite {
    fn new(name: &'static str, what: &'static str, source: &'static str) -> Self {
        Self {
            name,
            what,
            source,
            checks: Vec::new(),
        }
    }

    fn check(&mut self, id: impl Into<String>, f: impl FnOnce() -> Result<(), String>) {
        // a panic inside a check (an unwrap on a malformed vector, a cross-check between two entry points) is a failed check, not a crash
        let outcome = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
            Ok(Ok(())) => Outcome::Pass,
            Ok(Err(m)) => Outcome::Fail(m),
            Err(p) => Outcome::Fail(format!(
                "panic: {}",
                p.downcast_ref::<String>()
                    .map(String::as_str)
                    .or_else(|| p.downcast_ref::<&str>().copied())
                    .unwrap_or("(no message)")
            )),
        };
        self.checks.push(Check {
            id: id.into(),
            outcome,
        });
    }

    /// Records a check that cannot run yet. Nothing uses it at present; the tests keep the reporting path alive.
    #[cfg(test)]
    fn skip(&mut self, id: impl Into<String>, reason: &'static str) {
        self.checks.push(Check {
            id: id.into(),
            outcome: Outcome::Skip(reason),
        });
    }

    /// Number of passed checks.
    pub fn passed(&self) -> usize {
        self.count(|o| matches!(o, Outcome::Pass))
    }

    /// Number of failed checks.
    pub fn failed(&self) -> usize {
        self.count(|o| matches!(o, Outcome::Fail(_)))
    }

    /// Number of skipped checks.
    pub fn skipped(&self) -> usize {
        self.count(|o| matches!(o, Outcome::Skip(_)))
    }

    fn count(&self, f: impl Fn(&Outcome) -> bool) -> usize {
        self.checks.iter().filter(|c| f(&c.outcome)).count()
    }
}

/// The names of all suites, in the order [`run_all`] runs them.
pub const SUITES: &[&str] = &[
    "kdf",
    "milenage",
    "tuak",
    "ciphers",
    "sage",
    "snow-zuc",
    "eps",
    "5gs",
    "eap-rfc",
    "eap",
    "suci-spec",
    "suci",
    "mobility",
    "n3gpp",
    "nas",
    "akma",
    #[cfg(feature = "pcap-ngap")]
    "foreign-capture",
];

/// Runs one suite by name. While it runs the default panic message is suppressed: a panic inside a check is reported as a failure.
pub fn run_suite(name: &str) -> Option<Suite> {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let suite = run_suite_inner(name);
    std::panic::set_hook(previous);
    suite
}

fn run_suite_inner(name: &str) -> Option<Suite> {
    Some(match name {
        "kdf" => core_suites::kdf(),
        "milenage" => core_suites::milenage(),
        "tuak" => core_suites::tuak(),
        "ciphers" => core_suites::ciphers(),
        "sage" => core_suites::sage(),
        "snow-zuc" => core_suites::snow_zuc(),
        "eps" => annex::eps(),
        "5gs" => annex::five_gs(),
        "eap-rfc" => core_suites::eap_rfc(),
        "eap" => core_suites::eap_oracle(),
        "suci-spec" => procedures::suci_spec(),
        "suci" => procedures::suci_oracle(),
        "mobility" => procedures::mobility(),
        "n3gpp" => procedures::n3gpp(),
        "nas" => procedures::nas(),
        "akma" => procedures::akma(),
        #[cfg(feature = "pcap-ngap")]
        "foreign-capture" => capture::foreign_capture(),
        _ => return None,
    })
}

/// Runs every suite.
pub fn run_all() -> Vec<Suite> {
    SUITES.iter().filter_map(|n| run_suite(n)).collect()
}

// ---- helpers shared by the suites ----------------------------------------------------------------------------------

use serde_json::Value;

pub(crate) fn doc(text: &str) -> Value {
    serde_json::from_str(text).expect("the embedded vector file is valid JSON")
}

macro_rules! vectors {
    ($file:literal) => {
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../vectors/",
            $file
        ))
    };
}
pub(crate) use vectors;

pub(crate) fn field<'a>(v: &'a Value, k: &str) -> Result<&'a Value, String> {
    v.get(k)
        .ok_or_else(|| format!("vector field {k} is missing"))
}

pub(crate) fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str, String> {
    field(v, k)?
        .as_str()
        .ok_or_else(|| format!("vector field {k} is not text"))
}

pub(crate) fn num(v: &Value, k: &str) -> Result<u64, String> {
    field(v, k)?
        .as_u64()
        .ok_or_else(|| format!("vector field {k} is not a number"))
}

pub(crate) fn bytes(v: &Value, k: &str) -> Result<Vec<u8>, String> {
    sec_core::hex::decode(text(v, k)?).map_err(|e| format!("{k}: {e}"))
}

pub(crate) fn arr<const N: usize>(v: &Value, k: &str) -> Result<[u8; N], String> {
    let b = bytes(v, k)?;
    <[u8; N]>::try_from(b.as_slice())
        .map_err(|_| format!("{k} must be {N} octets, got {}", b.len()))
}

pub(crate) fn cases<'a>(d: &'a Value, k: &str) -> Vec<&'a Value> {
    d[k].as_array()
        .map(|a| a.iter().collect())
        .unwrap_or_default()
}

/// `got == want`, with the name of the quantity in the message.
pub(crate) fn same<T: PartialEq + Debug>(what: &str, got: T, want: T) -> Result<(), String> {
    if got == want {
        Ok(())
    } else {
        Err(format!("{what}: got {got:?}, expected {want:?}"))
    }
}

/// A hex string compared with an octet string.
pub(crate) fn same_hex(what: &str, got: &[u8], want: &str) -> Result<(), String> {
    let g = sec_core::hex::encode(got);
    if g.eq_ignore_ascii_case(want) {
        Ok(())
    } else {
        Err(format!("{what}: got {g}, expected {want}"))
    }
}

pub(crate) fn err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_skipped_check_is_counted_apart_from_passes_and_failures() {
        let mut s = Suite::new("demo", "demo", "demo");
        s.check("ok", || Ok(()));
        s.check("bad", || Err("no".into()));
        s.skip("later", "not implemented");
        assert_eq!((s.passed(), s.failed(), s.skipped()), (1, 1, 1));
    }

    #[test]
    fn every_suite_passes() {
        for s in run_all() {
            assert_eq!(
                s.failed(),
                0,
                "suite {}: {:?}",
                s.name,
                s.checks
                    .iter()
                    .filter(|c| matches!(c.outcome, Outcome::Fail(_)))
                    .collect::<Vec<_>>()
            );
            assert!(s.passed() > 0, "suite {} ran nothing", s.name);
        }
    }

    #[test]
    fn nothing_is_skipped() {
        let skipped: Vec<_> = run_all()
            .into_iter()
            .flat_map(|s| s.checks.into_iter().map(move |c| (s.name, c.id, c.outcome)))
            .filter(|(_, _, o)| matches!(o, Outcome::Skip(_)))
            .collect();
        assert!(skipped.is_empty(), "{skipped:?}");
    }

    #[test]
    fn a_wrong_vector_is_reported_as_a_failure() {
        let mut d = doc(vectors!("kdf.json"));
        let out = d["cases"][3]["out"].as_str().unwrap().to_owned();
        let flipped = format!(
            "{}{}",
            if out.starts_with('0') { "1" } else { "0" },
            &out[1..]
        );
        d["cases"][3]["out"] = Value::String(flipped);
        d["cases"][5]["s"] = Value::String("00".into());
        let s = core_suites::kdf_with(&d);
        assert_eq!(s.failed(), 2);
        assert_eq!(s.passed(), s.checks.len() - 2);
        let Outcome::Fail(m) = &s.checks[3].outcome else {
            panic!()
        };
        assert!(m.contains("output"), "{m}");
    }

    #[test]
    fn a_panic_inside_a_check_is_a_failure_not_a_crash() {
        let mut s = Suite::new("t", "", "");
        s.check("boom", || -> Result<(), String> {
            panic!("unwrap on a bad vector")
        });
        s.check("err", || Err("nope".into()));
        s.check("ok", || Ok(()));
        s.skip("later", "not implemented");
        assert_eq!((s.passed(), s.failed(), s.skipped()), (1, 2, 1));
        let Outcome::Fail(m) = &s.checks[0].outcome else {
            panic!()
        };
        assert!(m.contains("unwrap on a bad vector"));
    }

    #[test]
    fn suite_names_are_unique_and_known() {
        let mut seen = std::collections::BTreeSet::new();
        for n in SUITES {
            assert!(seen.insert(*n));
            assert_eq!(run_suite(n).unwrap().name, *n);
        }
        assert!(run_suite("nope").is_none());
    }
}
