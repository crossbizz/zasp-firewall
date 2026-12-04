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

/// Decision produced by `zasp-core`. Never carries raw payload bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verdict {
    pub action: Action,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redacted_text: Option<String>,
}

impl Verdict {
    /// Construct an allow verdict with no matched rule.
    pub fn allow() -> Self {
        Self {
            action: Action::Allow,
            rule_id: None,
            redacted_text: None,
        }
    }
}
