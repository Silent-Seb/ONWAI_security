//! Output of the subcommands: an ordered list of named fields printed as text or, with `--json`, as one JSON object.

use serde_json::{Map, Value};

/// One result: a title and named values in the order they should be shown.
#[derive(Debug, Default)]
pub struct Report {
    title: String,
    fields: Vec<(String, String)>,
    /// Structured values that only the JSON output shows (the text output has the same information in `fields`).
    json_only: Vec<(String, Value)>,
    failed: bool,
}

impl Report {
    /// A report with a heading such as `KDF (TS 33.220 B.2.0)`.
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            fields: Vec::new(),
            json_only: Vec::new(),
            failed: false,
        }
    }

    /// Adds a structured member that only `--json` prints (for example the per-suite counts of `selftest`).
    pub fn json_value(&mut self, name: impl Into<String>, value: Value) -> &mut Self {
        self.json_only.push((name.into(), value));
        self
    }

    /// Marks the result as a failed check: the report is printed and the process exits with code 1.
    pub fn mark_failed(&mut self) -> &mut Self {
        self.failed = true;
        self
    }

    /// Whether [`mark_failed`](Self::mark_failed) was called.
    pub fn failed(&self) -> bool {
        self.failed
    }

    /// Adds a named value.
    pub fn field(&mut self, name: impl Into<String>, value: impl Into<String>) -> &mut Self {
        self.fields.push((name.into(), value.into()));
        self
    }

    /// Renders as text (`name: value` lines) or as a JSON object (`"title"` plus one member per field).
    pub fn render(&self, json: bool) -> String {
        if json {
            let mut m = Map::new();
            m.insert("title".into(), Value::String(self.title.clone()));
            for (k, v) in &self.fields {
                m.insert(k.clone(), Value::String(v.clone()));
            }
            for (k, v) in &self.json_only {
                m.insert(k.clone(), v.clone());
            }
            return serde_json::to_string_pretty(&Value::Object(m))
                .expect("a string map serialises");
        }
        let width = self.fields.iter().map(|(k, _)| k.len()).max().unwrap_or(0);
        let mut s = format!("{}\n", self.title);
        for (k, v) in &self.fields {
            s.push_str(&format!("  {k:<width$}  {v}\n"));
        }
        s
    }
}
