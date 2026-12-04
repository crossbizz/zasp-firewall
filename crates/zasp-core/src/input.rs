//! Bounded per-request user input collection with source path tracking and safe decoding.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Maximum number of user-controlled values captured per request (docs/design.md section 7).
pub const DEFAULT_MAX_VALUES: usize = 512;

/// Maximum cumulative byte budget for captured values per request (64 KB).
pub const DEFAULT_MAX_TOTAL_BYTES: usize = 64 * 1024;

/// Maximum nesting depth when flattening structured JSON/form bodies.
pub const DEFAULT_MAX_DEPTH: usize = 8;

/// Origin of a user-controlled input value on an incoming request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputSource {
    Query,
    Body,
    Header,
    Cookie,
    Path,
    Unknown,
}

impl InputSource {
    /// Parse a source label into an `InputSource`, defaulting to `Unknown`.
    pub fn parse_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "query" | "query_param" | "querystring" => Self::Query,
            "body" | "json" | "form" => Self::Body,
            "header" | "headers" => Self::Header,
            "cookie" | "cookies" => Self::Cookie,
            "path" | "param" | "params" => Self::Path,
            _ => Self::Unknown,
        }
    }

    /// Canonical wire string matching `spec/events.v1.schema.json`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::Body => "body",
            Self::Header => "header",
            Self::Cookie => "cookie",
            Self::Path => "path",
            Self::Unknown => "unknown",
        }
    }
}

/// One captured user input value and its origin path (e.g. `body`, `filters.name`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputEntry {
    pub source: InputSource,
    pub path: String,
    pub value: String,
}

/// Bounded set of user inputs captured from the current request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputSet {
    entries: Vec<InputEntry>,
    total_bytes: usize,
    max_values: usize,
    max_total_bytes: usize,
    max_depth: usize,
    truncated: bool,
}

impl Default for InputSet {
    fn default() -> Self {
        Self::new()
    }
}

impl InputSet {
    /// Create an empty `InputSet` with design-default caps (512 values, 64 KB, depth 8).
    pub fn new() -> Self {
        Self::with_limits(DEFAULT_MAX_VALUES, DEFAULT_MAX_TOTAL_BYTES)
    }

    /// Create an empty `InputSet` with explicit value-count and byte caps.
    pub fn with_limits(max_values: usize, max_total_bytes: usize) -> Self {
        Self {
            entries: Vec::new(),
            total_bytes: 0,
            max_values,
            max_total_bytes,
            max_depth: DEFAULT_MAX_DEPTH,
            truncated: false,
        }
    }

    /// Build an `InputSet` from raw string values (used by corpus runners and simple callers).
    pub fn from_raw_values<I, S>(values: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut set = Self::new();
        for (idx, val) in values.into_iter().enumerate() {
            let s = val.as_ref();
            if !s.is_empty() {
                set.add(InputSource::Unknown, format!("input[{idx}]"), s);
            }
        }
        set
    }

    /// Add one user-controlled value, returning `false` if skipped due to caps or emptiness.
    pub fn add(
        &mut self,
        source: InputSource,
        path: impl Into<String>,
        value: impl Into<String>,
    ) -> bool {
        let value_str = value.into();
        if value_str.is_empty() {
            return false;
        }
        if self.entries.len() >= self.max_values {
            self.truncated = true;
            return false;
        }
        let next_bytes = self.total_bytes.saturating_add(value_str.len());
        if next_bytes > self.max_total_bytes {
            self.truncated = true;
            return false;
        }
        self.total_bytes = next_bytes;
        self.entries.push(InputEntry {
            source,
            path: path.into(),
            value: value_str,
        });
        true
    }

    /// Flatten a JSON value into scalar strings with dotted/indexed paths up to `max_depth`.
    pub fn add_json_value(&mut self, source: InputSource, prefix: &str, value: &Value) {
        self.flatten_json(source, prefix, value, 0);
    }

    fn flatten_json(&mut self, source: InputSource, prefix: &str, value: &Value, depth: usize) {
        if depth > self.max_depth || self.entries.len() >= self.max_values {
            self.truncated = true;
            return;
        }
        match value {
            Value::Null => {}
            Value::Bool(b) => {
                self.add(source, non_empty_path(prefix), b.to_string());
            }
            Value::Number(n) => {
                self.add(source, non_empty_path(prefix), n.to_string());
            }
            Value::String(s) => {
                self.add(source, non_empty_path(prefix), s.clone());
            }
            Value::Array(items) => {
                for (idx, item) in items.iter().enumerate() {
                    if self.entries.len() >= self.max_values {
                        self.truncated = true;
                        break;
                    }
                    let next = if prefix.is_empty() {
                        format!("[{idx}]")
                    } else {
                        format!("{prefix}[{idx}]")
                    };
                    self.flatten_json(source, &next, item, depth + 1);
                }
            }
            Value::Object(map) => {
                for (k, v) in map {
                    if self.entries.len() >= self.max_values {
                        self.truncated = true;
                        break;
                    }
                    let next = if prefix.is_empty() {
                        k.clone()
                    } else {
                        format!("{prefix}.{k}")
                    };
                    self.flatten_json(source, &next, v, depth + 1);
                }
            }
        }
    }

    pub fn entries(&self) -> &[InputEntry] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn is_truncated(&self) -> bool {
        self.truncated
    }
}

fn non_empty_path(prefix: &str) -> String {
    if prefix.is_empty() {
        "root".to_string()
    } else {
        prefix.to_string()
    }
}

/// Safely percent-decode a string (`%XX` and optional `+` -> space) without panicking.
pub fn url_decode(raw: &str, plus_as_space: bool) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        } else if plus_as_space && b == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
