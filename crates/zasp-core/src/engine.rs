use crate::verdict::Verdict;
use serde::{Deserialize, Serialize};

/// Sink category evaluated by classic input-correlated detectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SinkKind {
    Sql,
    Shell,
    Path,
    Ssrf,
}

/// Stub detection engine for Milestone M0.
///
/// Always returns `Verdict::allow()` until concrete detectors are built in M1+.
#[derive(Debug, Default, Clone)]
pub struct Engine;

impl Engine {
    /// Create a new stub engine instance.
    pub fn new() -> Self {
        Self
    }

    /// Evaluate a sink payload against captured user inputs.
    pub fn check(
        &self,
        _inputs: &[&str],
        _sink_kind: SinkKind,
        _dialect: Option<&str>,
        _payload: &str,
    ) -> Verdict {
        Verdict::allow()
    }
}
