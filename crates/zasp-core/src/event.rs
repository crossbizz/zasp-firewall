//! Detection events and bounded drop-oldest ring buffer conforming to `spec/events.v1.schema.json`.

use crate::config::ReportingMode;
use crate::hash::sha256_hex;
use crate::verdict::{Action, InputMatchRef};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

/// Wire schema identifier for batched events.
pub const EVENTS_SCHEMA_V1: &str = "zasp.firewall.events/v1";

/// Maximum events per single `events.v1` HTTP batch.
pub const MAX_EVENTS_PER_BATCH: usize = 100;

/// Event category enum matching `spec/events.v1.schema.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventCategory {
    Injection,
    Ssrf,
    PathTraversal,
    PromptInjection,
    SensitiveData,
    Mcp,
    Ingress,
}

/// Severity level enum matching `spec/events.v1.schema.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

/// Sink metadata for an event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SinkInfo {
    pub kind: String,
    pub package: String,
    pub operation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dialect: Option<String>,
}

impl SinkInfo {
    pub fn new(
        kind: impl Into<String>,
        package: impl Into<String>,
        operation: impl Into<String>,
        dialect: Option<&str>,
    ) -> Self {
        Self {
            kind: kind.into(),
            package: package.into(),
            operation: operation.into(),
            dialect: dialect.map(str::to_string),
        }
    }
}

/// Input field metadata for an event (never carries the raw value).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputRef {
    pub source: String,
    pub path: String,
}

impl From<&InputMatchRef> for InputRef {
    fn from(value: &InputMatchRef) -> Self {
        Self {
            source: value.source.as_str().to_string(),
            path: value.path.clone(),
        }
    }
}

/// Privacy-safe payload digest metadata (`metadata_only` default).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadMeta {
    pub bytes: usize,
    pub sha256: String,
}

impl PayloadMeta {
    pub fn from_payload(payload: &str) -> Self {
        Self {
            bytes: payload.len(),
            sha256: sha256_hex(payload.as_bytes()),
        }
    }
}

/// Opt-in redacted snippet (only emitted in `ReportingMode::Full`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceSnippet {
    pub snippet: String,
    pub truncated: bool,
}

/// Request metadata attached to a detection event.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
}

/// Authenticated actor metadata attached to a detection event.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActorInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
}

/// AI model boundary metadata attached to LLM guardrail detection events.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direction: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
}

/// MCP server & tool metadata attached to MCP governance detection events.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpInfo {
    pub server_identity: String,
    pub tool: String,
    pub risk: String,
}

/// Correlated attack-wave summary metadata (zero raw payloads).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaveInfo {
    pub detections: u32,
    pub distinct_rules: usize,
    pub window_secs: u64,
    pub cooldown_secs: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<String>,
}

/// Single detection event record conforming to `spec/events.v1.schema.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub event_id: String,
    pub at: String,
    pub rule_id: String,
    pub category: EventCategory,
    pub severity: Severity,
    pub action: Action,
    pub policy_version: u64,
    pub sink: SinkInfo,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<InputRef>,
    pub payload: PayloadMeta,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<EvidenceSnippet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<RequestInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<ActorInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai: Option<AiInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp: Option<McpInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wave: Option<WaveInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stack: Vec<String>,
}

impl Event {
    /// Construct a detection event from metadata and raw payload, strictly honoring `reporting_mode`.
    #[allow(clippy::too_many_arguments)]
    pub fn from_detection(
        event_id: String,
        at: String,
        rule_id: String,
        category: EventCategory,
        severity: Severity,
        action: Action,
        policy_version: u64,
        sink: SinkInfo,
        input: Option<InputRef>,
        payload: &str,
        reporting_mode: ReportingMode,
        request: Option<RequestInfo>,
        actor: Option<ActorInfo>,
    ) -> Self {
        Self::from_detection_with_ai(
            event_id,
            at,
            rule_id,
            category,
            severity,
            action,
            policy_version,
            sink,
            input,
            payload,
            reporting_mode,
            request,
            actor,
            None,
        )
    }

    /// Construct a detection event with optional AI context, strictly honoring `reporting_mode`.
    #[allow(clippy::too_many_arguments)]
    pub fn from_detection_with_ai(
        event_id: String,
        at: String,
        rule_id: String,
        category: EventCategory,
        severity: Severity,
        action: Action,
        policy_version: u64,
        sink: SinkInfo,
        input: Option<InputRef>,
        payload: &str,
        reporting_mode: ReportingMode,
        request: Option<RequestInfo>,
        actor: Option<ActorInfo>,
        ai: Option<AiInfo>,
    ) -> Self {
        Self::from_detection_with_context(
            event_id,
            at,
            rule_id,
            category,
            severity,
            action,
            policy_version,
            sink,
            input,
            payload,
            reporting_mode,
            request,
            actor,
            ai,
            None,
        )
    }

    /// Construct a detection event with optional AI and MCP context, honoring `reporting_mode`.
    #[allow(clippy::too_many_arguments)]
    pub fn from_detection_with_context(
        event_id: String,
        at: String,
        rule_id: String,
        category: EventCategory,
        severity: Severity,
        action: Action,
        policy_version: u64,
        sink: SinkInfo,
        input: Option<InputRef>,
        payload: &str,
        reporting_mode: ReportingMode,
        request: Option<RequestInfo>,
        actor: Option<ActorInfo>,
        ai: Option<AiInfo>,
        mcp: Option<McpInfo>,
    ) -> Self {
        let evidence = match reporting_mode {
            ReportingMode::MetadataOnly => None,
            ReportingMode::Full => Some(EvidenceSnippet {
                snippet: "[REDACTED]".to_string(),
                truncated: payload.len() > 128,
            }),
        };
        Self {
            event_id,
            at,
            rule_id,
            category,
            severity,
            action,
            policy_version,
            sink,
            input,
            payload: PayloadMeta::from_payload(payload),
            evidence,
            request,
            actor,
            ai,
            mcp,
            wave: None,
            stack: Vec::new(),
        }
    }

    /// Construct a single correlated attack-wave event carrying metadata only (zero raw payload).
    #[allow(clippy::too_many_arguments)]
    pub fn from_attack_wave(
        event_id: String,
        at: String,
        action: Action,
        policy_version: u64,
        sink: SinkInfo,
        reporting_mode: ReportingMode,
        request: Option<RequestInfo>,
        actor: Option<ActorInfo>,
        wave: WaveInfo,
    ) -> Self {
        let mut evt = Self::from_detection(
            event_id,
            at,
            crate::ingress::attack_wave::RULE_ATTACK_WAVE.to_string(),
            EventCategory::Ingress,
            Severity::High,
            action,
            policy_version,
            sink,
            None,
            "",
            reporting_mode,
            request,
            actor,
        );
        evt.wave = Some(wave);
        evt
    }
}

/// Batch envelope sent to `POST /api/v1/firewall/events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventBatch {
    pub schema: String,
    pub instance_id: String,
    pub events: Vec<Event>,
}

impl EventBatch {
    pub fn new(instance_id: impl Into<String>, events: Vec<Event>) -> Self {
        Self {
            schema: EVENTS_SCHEMA_V1.to_string(),
            instance_id: instance_id.into(),
            events,
        }
    }
}

/// Bounded drop-oldest ring buffer with exact dropped-event accounting.
#[derive(Debug)]
pub struct EventBuffer {
    queue: VecDeque<Event>,
    capacity: usize,
    dropped_count: u64,
}

impl EventBuffer {
    /// Create a new bounded buffer with at least capacity 1.
    pub fn with_capacity(capacity: usize) -> Self {
        let bounded = capacity.max(1);
        Self {
            queue: VecDeque::with_capacity(bounded.min(1_024)),
            capacity: bounded,
            dropped_count: 0,
        }
    }

    /// Push a new event. When full, evicts the oldest event and increments `dropped_count`.
    pub fn push(&mut self, event: Event) {
        if self.queue.len() >= self.capacity {
            let _ = self.queue.pop_front();
            self.dropped_count = self.dropped_count.saturating_add(1);
        }
        self.queue.push_back(event);
    }

    /// Drain up to `max_events` oldest events in FIFO order.
    pub fn drain(&mut self, max_events: usize) -> Vec<Event> {
        let count = max_events.min(self.queue.len());
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            if let Some(evt) = self.queue.pop_front() {
                out.push(evt);
            }
        }
        out
    }

    /// Resize buffer capacity, dropping oldest events if the current queue exceeds `new_capacity`.
    pub fn set_capacity(&mut self, new_capacity: usize) {
        let bounded = new_capacity.max(1);
        self.capacity = bounded;
        while self.queue.len() > self.capacity {
            let _ = self.queue.pop_front();
            self.dropped_count = self.dropped_count.saturating_add(1);
        }
    }

    pub fn len(&self) -> usize {
        self.queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn dropped_count(&self) -> u64 {
        self.dropped_count
    }
}
