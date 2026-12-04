//! Sans-I/O detection engine with atomic config swap and bounded drop-oldest event buffering.

use crate::config::{Config, ConfigError, RuleMode};
use crate::event::{
    ActorInfo, Event, EventBatch, EventBuffer, EventCategory, InputRef, RequestInfo, Severity,
    SinkInfo, MAX_EVENTS_PER_BATCH,
};
use crate::input::InputSet;
use crate::verdict::{Action, InputMatchRef, Verdict};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

/// Sink category evaluated by classic input-correlated detectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SinkKind {
    Sql,
    Shell,
    Path,
    Ssrf,
}

impl SinkKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Sql => "sql",
            Self::Shell => "shell",
            Self::Path => "path",
            Self::Ssrf => "ssrf",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "sql" => Some(Self::Sql),
            "shell" => Some(Self::Shell),
            "path" => Some(Self::Path),
            "ssrf" => Some(Self::Ssrf),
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

/// Core detection engine. Thread-safe, WASM-safe, zero I/O, zero panics.
#[derive(Debug)]
pub struct Engine {
    config: RwLock<Arc<Config>>,
    events: Mutex<EventBuffer>,
    event_seq: AtomicU64,
}

impl Default for Engine {
    fn default() -> Self {
        Self::new()
    }
}

impl Engine {
    /// Create a new engine with built-in secure defaults.
    pub fn new() -> Self {
        Self::with_config(Config::default())
    }

    /// Create a new engine with an explicit initial `Config`.
    pub fn with_config(config: Config) -> Self {
        let cap = config.event_buffer_capacity;
        Self {
            config: RwLock::new(Arc::new(config)),
            events: Mutex::new(EventBuffer::with_capacity(cap)),
            event_seq: AtomicU64::new(1),
        }
    }

    /// Return a cheap `Arc` snapshot of the active configuration.
    pub fn config(&self) -> Arc<Config> {
        match self.config.read() {
            Ok(guard) => Arc::clone(&guard),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        }
    }

    /// Validate and atomically replace the active policy configuration.
    ///
    /// On validation error, the prior configuration remains untouched.
    pub fn swap_config(&self, config: Config) -> Result<u64, ConfigError> {
        config.validate()?;
        let version = config.version;
        let new_cap = config.event_buffer_capacity;
        let arc = Arc::new(config);
        match self.config.write() {
            Ok(mut guard) => *guard = arc,
            Err(poisoned) => *poisoned.into_inner() = arc,
        }
        match self.events.lock() {
            Ok(mut guard) => guard.set_capacity(new_cap),
            Err(poisoned) => poisoned.into_inner().set_capacity(new_cap),
        }
        Ok(version)
    }

    /// Parse, validate, and atomically swap a JSON configuration bundle.
    pub fn swap_config_json(&self, json: &str) -> Result<u64, ConfigError> {
        let cfg = Config::from_json(json)?;
        self.swap_config(cfg)
    }

    /// Record a detection event into the bounded drop-oldest ring buffer.
    pub fn record_event(&self, event: Event) {
        match self.events.lock() {
            Ok(mut guard) => guard.push(event),
            Err(poisoned) => poisoned.into_inner().push(event),
        }
    }

    /// Drain up to `max_events` oldest events from the ring buffer.
    pub fn drain_events(&self, max_events: usize) -> Vec<Event> {
        match self.events.lock() {
            Ok(mut guard) => guard.drain(max_events),
            Err(poisoned) => poisoned.into_inner().drain(max_events),
        }
    }

    /// Drain up to `max_events` (capped at 100) into an `events.v1` batch envelope.
    pub fn drain_event_batch(&self, instance_id: &str, max_events: usize) -> EventBatch {
        let bounded = max_events.min(MAX_EVENTS_PER_BATCH);
        let events = self.drain_events(bounded);
        EventBatch::new(instance_id, events)
    }

    /// Current number of events queued in the ring buffer.
    pub fn buffered_events(&self) -> usize {
        match self.events.lock() {
            Ok(guard) => guard.len(),
            Err(poisoned) => poisoned.into_inner().len(),
        }
    }

    /// Cumulative number of oldest events evicted due to buffer overflow.
    pub fn dropped_events(&self) -> u64 {
        match self.events.lock() {
            Ok(guard) => guard.dropped_count(),
            Err(poisoned) => poisoned.into_inner().dropped_count(),
        }
    }

    /// Simple sink check helper taking raw string slices.
    pub fn check(
        &self,
        inputs: &[&str],
        sink_kind: SinkKind,
        dialect: Option<&str>,
        payload: &str,
    ) -> Verdict {
        if inputs.is_empty() || payload.is_empty() {
            return Verdict::allow();
        }
        let input_set = InputSet::from_raw_values(inputs.iter().copied());
        let req = CheckRequest {
            inputs: &input_set,
            sink_kind,
            sink_package: sink_kind.as_str(),
            sink_operation: "execute",
            dialect,
            payload,
            argv: None,
            resolved_ips: None,
            service: None,
            request: None,
            actor: None,
            event_id: None,
            timestamp: None,
        };
        self.check_request(&req)
    }

    /// Convenience helper for argument-vector shell execution checks without a shell.
    pub fn check_shell_argv(&self, inputs: &[&str], argv: &[String], payload: &str) -> Verdict {
        if inputs.is_empty() || (payload.is_empty() && argv.is_empty()) {
            return Verdict::allow();
        }
        let input_set = InputSet::from_raw_values(inputs.iter().copied());
        let joined;
        let effective_payload = if payload.is_empty() {
            joined = argv.join(" ");
            joined.as_str()
        } else {
            payload
        };
        let req = CheckRequest {
            inputs: &input_set,
            sink_kind: SinkKind::Shell,
            sink_package: "shell",
            sink_operation: "exec_argv",
            dialect: Some("argv"),
            payload: effective_payload,
            argv: Some(argv),
            resolved_ips: None,
            service: None,
            request: None,
            actor: None,
            event_id: None,
            timestamp: None,
        };
        self.check_request(&req)
    }

    /// Convenience helper for SSRF checks with optional connect-time resolved IPs.
    pub fn check_ssrf(
        &self,
        inputs: &[&str],
        dialect: Option<&str>,
        payload: &str,
        resolved_ips: &[String],
    ) -> Verdict {
        if inputs.is_empty() || payload.is_empty() {
            return Verdict::allow();
        }
        let input_set = InputSet::from_raw_values(inputs.iter().copied());
        let req = CheckRequest {
            inputs: &input_set,
            sink_kind: SinkKind::Ssrf,
            sink_package: "ssrf",
            sink_operation: "connect",
            dialect,
            payload,
            argv: None,
            resolved_ips: if resolved_ips.is_empty() {
                None
            } else {
                Some(resolved_ips)
            },
            service: None,
            request: None,
            actor: None,
            event_id: None,
            timestamp: None,
        };
        self.check_request(&req)
    }

    /// Full contextual sink check that evaluates policy and buffers events on detection.
    pub fn check_request(&self, req: &CheckRequest<'_>) -> Verdict {
        if req.inputs.is_empty() || req.payload.is_empty() {
            return Verdict::allow();
        }
        let cfg = self.config();
        if cfg.is_kill_switched() || req.payload.len() > cfg.max_payload_scan_bytes {
            return Verdict::allow();
        }

        let detection = self.detect_sink(req);
        let Some((rule_id, category, severity, matched_input)) = detection else {
            return Verdict::allow();
        };

        let route = req.request.as_ref().and_then(|r| r.route.as_deref());
        let role = req.actor.as_ref().and_then(|a| a.role.as_deref());
        let mode = cfg.effective_mode(rule_id, route, req.service, role, Some(req.sink_package));

        let (verdict, action) = match mode {
            RuleMode::Off => return Verdict::allow(),
            RuleMode::Monitor => (
                Verdict::monitor(rule_id, matched_input.clone()),
                Action::Monitor,
            ),
            RuleMode::Block | RuleMode::Redact => (
                Verdict::block(rule_id, matched_input.clone()),
                Action::Block,
            ),
        };

        let event_id = match req.event_id {
            Some(id) if !id.is_empty() => id.to_string(),
            _ => {
                let seq = self.event_seq.fetch_add(1, Ordering::Relaxed);
                format!("evt-{seq:016x}")
            }
        };
        let at = req
            .timestamp
            .filter(|t| !t.is_empty())
            .unwrap_or("1970-01-01T00:00:00Z")
            .to_string();

        let event = Event::from_detection(
            event_id,
            at,
            rule_id.to_string(),
            category,
            severity,
            action,
            cfg.version,
            SinkInfo::new(
                req.sink_kind.as_str(),
                req.sink_package,
                req.sink_operation,
                req.dialect,
            ),
            matched_input.as_ref().map(InputRef::from),
            req.payload,
            cfg.reporting.mode,
            req.request.clone(),
            req.actor.clone(),
        );
        self.record_event(event);
        verdict
    }

    fn detect_sink(
        &self,
        req: &CheckRequest<'_>,
    ) -> Option<(&'static str, EventCategory, Severity, Option<InputMatchRef>)> {
        match req.sink_kind {
            SinkKind::Sql => {
                crate::detectors::sql::detect_sql_injection(req.inputs, req.dialect, req.payload)
                    .map(|matched| {
                        (
                            crate::detectors::sql::RULE_SQL_INJECTION,
                            EventCategory::Injection,
                            Severity::Critical,
                            Some(matched),
                        )
                    })
            }
            SinkKind::Shell => crate::detectors::shell::detect_shell_injection(
                req.inputs,
                req.dialect,
                req.payload,
                req.argv,
            )
            .map(|matched| {
                (
                    crate::detectors::shell::RULE_SHELL_INJECTION,
                    EventCategory::Injection,
                    Severity::Critical,
                    Some(matched),
                )
            }),
            SinkKind::Path => {
                crate::detectors::path::detect_path_traversal(req.inputs, req.dialect, req.payload)
                    .map(|matched| {
                        (
                            crate::detectors::path::RULE_PATH_TRAVERSAL,
                            EventCategory::PathTraversal,
                            Severity::High,
                            Some(matched),
                        )
                    })
            }
            SinkKind::Ssrf => crate::detectors::ssrf::detect_ssrf(
                req.inputs,
                req.dialect,
                req.payload,
                req.resolved_ips,
            )
            .map(|matched| {
                (
                    crate::detectors::ssrf::RULE_SSRF,
                    EventCategory::Ssrf,
                    Severity::High,
                    Some(matched),
                )
            }),
        }
    }
}
