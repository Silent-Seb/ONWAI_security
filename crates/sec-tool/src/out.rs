//! Output of the subcommands: an ordered list of named fields printed as text or, with `--json`, as one JSON object.

use serde_json::{Map, Value};

/// One result: a title and named values in the order they should be shown.
#[derive(Debug, Default)]
pub struct Report {
    title: String,
    fields: Vec<(String, String)>,
}

impl Report {
    /// A report with a heading such as `KDF (TS 33.220 B.2.0)`.
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            fields: Vec::new(),
        }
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
