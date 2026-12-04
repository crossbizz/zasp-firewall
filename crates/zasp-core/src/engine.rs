//! Sans-I/O detection engine with atomic config swap and bounded drop-oldest event buffering.

use crate::config::{Config, ConfigError, RuleMode};
use crate::event::{
    AiInfo, Event, EventBatch, EventBuffer, EventCategory, InputRef, Severity, SinkInfo,
    MAX_EVENTS_PER_BATCH,
};
use crate::guardrails::{scan_guardrails, ScanDirection, ScanTextRequest};
use crate::input::InputSet;
pub use crate::sink::{CheckRequest, SinkKind};
use crate::verdict::{Action, InputMatchRef, Verdict};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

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

    pub(crate) fn next_event_id(&self) -> String {
        let seq = self.event_seq.fetch_add(1, Ordering::Relaxed);
        format!("evt-{seq:016x}")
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
        if sink_kind == SinkKind::Llm {
            let direction = ScanDirection::parse(dialect.unwrap_or("input"));
            return self.scan_guardrails(direction, payload);
        }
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

    /// Convenience helper for scanning text crossing an LLM boundary.
    pub fn scan_guardrails(&self, direction: ScanDirection, text: &str) -> Verdict {
        let req = ScanTextRequest {
            direction,
            text,
            sink_package: "llm",
            sink_operation: "scan_text",
            provider: None,
            model: None,
            agent_id: None,
            service: None,
            request: None,
            actor: None,
            event_id: None,
            timestamp: None,
        };
        self.scan_text(&req)
    }

    /// Contextual LLM guardrail scan evaluating all 11 Zasp rules and buffering metadata-only events.
    pub fn scan_text(&self, req: &ScanTextRequest<'_>) -> Verdict {
        if req.text.is_empty() {
            return Verdict::allow();
        }
        let cfg = self.config();
        if cfg.is_kill_switched() || req.text.len() > cfg.max_payload_scan_bytes {
            return Verdict::allow();
        }

        let route = req.request.as_ref().and_then(|r| r.route.as_deref());
        let role = req.actor.as_ref().and_then(|a| a.role.as_deref());
        let outcome = scan_guardrails(
            &cfg,
            req.direction,
            req.text,
            route,
            req.service,
            role,
            Some(req.sink_package),
        );

        if outcome.verdict.action == Action::Allow {
            return outcome.verdict;
        }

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
        let rule_id = outcome
            .verdict
            .rule_id
            .clone()
            .unwrap_or_else(|| "guardrail".to_string());
        let category = outcome.category.unwrap_or(EventCategory::SensitiveData);
        let severity = outcome.severity.unwrap_or(Severity::High);
        let ai_info = Some(AiInfo {
            provider: req.provider.map(str::to_string),
            model: req.model.map(str::to_string),
            direction: Some(req.direction.as_str().to_string()),
            agent_id: req.agent_id.map(str::to_string),
        });

        let event = Event::from_detection_with_ai(
            event_id,
            at,
            rule_id,
            category,
            severity,
            outcome.verdict.action,
            cfg.version,
            SinkInfo::new(
                "llm",
                req.sink_package,
                req.sink_operation,
                Some(req.direction.as_str()),
            ),
            None,
            req.text,
            cfg.reporting.mode,
            req.request.clone(),
            req.actor.clone(),
            ai_info,
        );
        self.record_event(event);
        outcome.verdict
    }

    /// Create a stateful streaming guardrail scanner backed by the current engine policy.
    pub fn new_stream_scanner(&self, direction: ScanDirection) -> crate::guardrails::StreamScanner {
        crate::guardrails::StreamScanner::new(self.config(), direction)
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
        if req.sink_kind == SinkKind::Llm {
            let scan_req = ScanTextRequest {
                direction: ScanDirection::parse(req.dialect.unwrap_or("input")),
                text: req.payload,
                sink_package: req.sink_package,
                sink_operation: req.sink_operation,
                provider: None,
                model: None,
                agent_id: None,
                service: req.service,
                request: req.request.clone(),
                actor: req.actor.clone(),
                event_id: req.event_id,
                timestamp: req.timestamp,
            };
            return self.scan_text(&scan_req);
        }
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
        let method = req.request.as_ref().and_then(|r| r.method.as_deref());
        let role = req.actor.as_ref().and_then(|a| a.role.as_deref());
        let mode = cfg.effective_mode_with_method(
            rule_id,
            route,
            method,
            req.service,
            role,
            Some(req.sink_package),
        );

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
            SinkKind::Llm | SinkKind::Mcp => None,
        }
    }
}
