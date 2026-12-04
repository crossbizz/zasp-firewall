//! Detection verdict types returned by `zasp-core`.

use crate::input::InputSource;
use serde::{Deserialize, Serialize};

/// Action returned by the detection core for a sink check, text scan, or tool authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Allow,
    Monitor,
    Redact,
    Block,
}

/// Metadata identifying which user input field triggered a detection (never carries raw value).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputMatchRef {
    pub source: InputSource,
    pub path: String,
}

/// Decision produced by `zasp-core`. Never carries raw payload bytes or raw input values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verdict {
    pub action: Action,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redacted_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_source: Option<InputMatchRef>,
}

impl Verdict {
    /// Construct an allow verdict with no matched rule.
    pub fn allow() -> Self {
        Self {
            action: Action::Allow,
            rule_id: None,
            redacted_text: None,
            input_source: None,
        }
    }

    /// Construct a block verdict for `rule_id`.
    pub fn block(rule_id: impl Into<String>, input_source: Option<InputMatchRef>) -> Self {
        Self {
            action: Action::Block,
            rule_id: Some(rule_id.into()),
            redacted_text: None,
            input_source,
        }
    }

    /// Construct a monitor verdict for `rule_id`.
    pub fn monitor(rule_id: impl Into<String>, input_source: Option<InputMatchRef>) -> Self {
        Self {
            action: Action::Monitor,
            rule_id: Some(rule_id.into()),
            redacted_text: None,
            input_source,
        }
    }

    /// Construct a redact verdict carrying already-redacted text.
    pub fn redact(rule_id: impl Into<String>, redacted_text: String) -> Self {
        Self {
            action: Action::Redact,
            rule_id: Some(rule_id.into()),
            redacted_text: Some(redacted_text),
            input_source: None,
        }
    }
}
