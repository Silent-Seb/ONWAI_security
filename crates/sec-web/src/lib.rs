//! WebAssembly wrapper of the verification tool: the page calls the very same code as the command line.
//!
//! The whole interface is three functions on JSON strings:
//!
//! * [`run`]: `["onwai-sec", "kdf", "--key", …]` → `{"code": 0, "stdout": "…", "stderr": "…"}`. It is `sec_tool::cli::run`, so every
//!   command, option, `--json`, `--explain` and exit code of the CLI is available, and `selftest` runs the embedded vectors.
//! * [`describe`]: every command with its options, from which the page builds its forms (so the forms cannot drift from the CLI).
//! * [`version`]: the tool version.
//!
//! Keys never leave the browser: the page is static, the module has no network access, and random numbers (for SUCI concealment) come
//! from `crypto.getRandomValues`.
#![forbid(unsafe_code)]

use wasm_bindgen::prelude::*;

/// Runs the tool with the arguments given as a JSON array of strings (the first is the program name).
/// Returns `{"code", "stdout", "stderr"}` as JSON. A malformed argument array gives code 2.
#[wasm_bindgen]
pub fn run(args_json: &str) -> String {
    run_json(args_json)
}

/// All commands and their options (see `sec_tool::cli::describe`) as JSON.
#[wasm_bindgen]
pub fn describe() -> String {
    sec_tool::cli::describe().to_string()
}

/// The tool version.
#[wasm_bindgen]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

/// The implementation of [`run`], callable (and tested) without a browser.
pub fn run_json(args_json: &str) -> String {
    let outcome = match serde_json::from_str::<Vec<String>>(args_json) {
        Ok(args) if !args.is_empty() => sec_tool::cli::run(args),
        _ => sec_tool::cli::Outcome {
            code: 2,
            stdout: String::new(),
            stderr: "the arguments must be a non-empty JSON array of strings\n".to_owned(),
        },
    };
    serde_json::json!({ "code": outcome.code, "stdout": outcome.stdout, "stderr": outcome.stderr })
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn call(args: &[&str]) -> Value {
        serde_json::from_str(&run_json(&serde_json::to_string(args).unwrap())).unwrap()
    }

    #[test]
    fn runs_a_command_like_the_cli() {
        let v = call(&[
            "onwai-sec",
            "--json",
            "suci",
            "keygen",
            "--profile",
            "a",
            "--private",
            "c53c22208b61860b06c62e5406a7b330c2b577aa5558981510d128247d38bd1d",
        ]);
        assert_eq!(v["code"], 0);
        let out: Value = serde_json::from_str(v["stdout"].as_str().unwrap()).unwrap();
        assert_eq!(
            out["public_key"],
            "5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650"
        );
    }

    #[test]
    fn failures_and_usage_errors_keep_their_codes() {
        let bad_mac = call(&[
            "onwai-sec",
            "suci",
            "deconceal",
            "--suci",
            "suci-0-1",
            "--hn-private",
            "00",
        ]);
        assert_eq!(bad_mac["code"], 1);
        assert!(bad_mac["stderr"].as_str().unwrap().contains("onwai-sec:"));
        assert_eq!(call(&["onwai-sec", "nonsense"])["code"], 2);
        assert_eq!(call(&["onwai-sec", "--help"])["code"], 0);
        assert!(run_json("not json").contains("\"code\":2"));
        assert!(run_json("[]").contains("\"code\":2"));
    }

    #[test]
    fn selftest_runs_inside_the_module() {
        let v = call(&["onwai-sec", "--json", "selftest"]);
        assert_eq!(v["code"], 0);
        let out: Value = serde_json::from_str(v["stdout"].as_str().unwrap()).unwrap();
        assert_eq!(out["counts"]["fail"], 0);
        assert!(out["counts"]["pass"].as_u64().unwrap() >= 700);
    }

    #[test]
    fn describe_lists_every_command_with_its_options() {
        let d: Value = serde_json::from_str(&describe()).unwrap();
        let cmds = d["commands"].as_array().unwrap();
        let names: Vec<&str> = cmds.iter().map(|c| c["name"].as_str().unwrap()).collect();
        for n in [
            "kdf", "milenage", "aka", "eps", "5g", "eap", "suci", "mobility", "n3gpp", "nas",
            "selftest", "chain", "cipher", "mac",
        ] {
            assert!(names.contains(&n), "{n} missing from {names:?}");
        }
        let kdf = cmds.iter().find(|c| c["name"] == "kdf").unwrap();
        let args = kdf["args"].as_array().unwrap();
        assert!(
            args.iter()
                .any(|a| a["long"] == "key" && a["required"] == true)
        );
        // subcommands carry their own options; global flags are not repeated
        let suci = cmds.iter().find(|c| c["name"] == "suci").unwrap();
        let conceal = suci["subcommands"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "conceal")
            .unwrap();
        let scheme = conceal["args"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["long"] == "scheme")
            .unwrap();
        assert!(
            scheme["choices"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c == "a")
        );
        assert!(
            conceal["args"]
                .as_array()
                .unwrap()
                .iter()
                .all(|a| a["long"] != "json" && a["long"] != "explain")
        );
        assert_eq!(conceal["path"], serde_json::json!(["suci", "conceal"]));
    }

    #[test]
    fn version_matches_the_package() {
        assert_eq!(version(), env!("CARGO_PKG_VERSION"));
    }
}

#[cfg(test)]
mod example_tests {
    use super::*;
    use serde_json::Value;

    /// Every example of the page runs and succeeds: the examples cannot drift from the commands.
    #[test]
    fn every_example_of_the_page_runs() {
        let text = include_str!("../www/examples.json");
        let examples: Value = serde_json::from_str(text).unwrap();
        let examples = examples.as_object().unwrap();
        assert!(examples.len() >= 15);
        for (path, args) in examples {
            let mut a = vec!["onwai-sec".to_owned()];
            a.extend(path.split('/').map(str::to_owned));
            a.extend(args.as_str().unwrap().split_whitespace().map(str::to_owned));
            let v: Value =
                serde_json::from_str(&run_json(&serde_json::to_string(&a).unwrap())).unwrap();
            assert_eq!(v["code"], 0, "example {path}: {}", v["stderr"]);
        }
    }
}
