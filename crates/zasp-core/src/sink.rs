//! Sink classification and contextual check request types for `Engine`.

use crate::event::{ActorInfo, RequestInfo};
use crate::input::InputSet;
use serde::{Deserialize, Serialize};

/// Sink category evaluated by detectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SinkKind {
    Sql,
    Shell,
    Path,
    Ssrf,
    Nosql,
    Ingress,
    Llm,
    Mcp,
}

impl SinkKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Sql => "sql",
            Self::Shell => "shell",
            Self::Path => "path",
            Self::Ssrf => "ssrf",
            Self::Nosql => "nosql",
            Self::Ingress => "ingress",
            Self::Llm => "llm",
            Self::Mcp => "mcp",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "sql" => Some(Self::Sql),
            "shell" => Some(Self::Shell),
            "path" => Some(Self::Path),
            "ssrf" => Some(Self::Ssrf),
            "nosql" => Some(Self::Nosql),
            "ingress" => Some(Self::Ingress),
            "llm" => Some(Self::Llm),
            "mcp" => Some(Self::Mcp),
            _ => None,
        }
    }
}

/// Contextual request parameters passed into `Engine::check_request`.
#[derive(Debug, Clone)]
pub struct CheckRequest<'a> {
    pub inputs: &'a InputSet,
    pub sink_kind: SinkKind,
    pub sink_package: &'a str,
    pub sink_operation: &'a str,
    pub dialect: Option<&'a str>,
    pub payload: &'a str,
    pub argv: Option<&'a [String]>,
    pub resolved_ips: Option<&'a [String]>,
    pub service: Option<&'a str>,
    pub request: Option<RequestInfo>,
    pub actor: Option<ActorInfo>,
    pub event_id: Option<&'a str>,
    pub timestamp: Option<&'a str>,
}
