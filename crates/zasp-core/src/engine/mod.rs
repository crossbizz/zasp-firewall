//! Sans-I/O detection engine with atomic config swap and bounded drop-oldest event buffering.

mod classic;

use crate::config::{Config, ConfigError};
use crate::event::{
    AiInfo, Event, EventBatch, EventBuffer, EventCategory, Severity, SinkInfo, MAX_EVENTS_PER_BATCH,
};
use crate::guardrails::{scan_guardrails, ScanDirection, ScanTextRequest};
pub use crate::sink::{CheckRequest, SinkKind};
use crate::verdict::{Action, Verdict};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

/// Core detection engine. Thread-safe, WASM-safe, zero I/O, zero panics.
#[derive(Debug)]
pub struct Engine {
    config: RwLock<Arc<Config>>,
    events: Mutex<EventBuffer>,
    rate_limiter: Mutex<crate::ingress::rate_limit::RateLimiterState>,
    attack_waves: Mutex<crate::ingress::attack_wave::AttackWaveState>,
    event_seq: AtomicU64,
    unparseable_sql_count: AtomicU64,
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
            rate_limiter: Mutex::new(crate::ingress::rate_limit::RateLimiterState::default()),
            attack_waves: Mutex::new(crate::ingress::attack_wave::AttackWaveState::default()),
            event_seq: AtomicU64::new(1),
            unparseable_sql_count: AtomicU64::new(0),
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
        let prev_cfg = self.config();
        let rate_limits_changed = prev_cfg.rate_limits != config.rate_limits;
        let attack_wave_changed = prev_cfg.attack_wave != config.attack_wave;
        let arc = Arc::new(config);
        match self.config.write() {
            Ok(mut guard) => *guard = arc,
            Err(poisoned) => *poisoned.into_inner() = arc,
        }
        match self.events.lock() {
            Ok(mut guard) => guard.set_capacity(new_cap),
            Err(poisoned) => poisoned.into_inner().set_capacity(new_cap),
        }
        if rate_limits_changed {
            match self.rate_limiter.lock() {
                Ok(mut guard) => guard.clear(),
                Err(poisoned) => poisoned.into_inner().clear(),
            }
        }
        if attack_wave_changed {
            match self.attack_waves.lock() {
                Ok(mut guard) => guard.clear(),
                Err(poisoned) => poisoned.into_inner().clear(),
            }
        }
        Ok(version)
    }

    pub(crate) fn rate_limiter(&self) -> &Mutex<crate::ingress::rate_limit::RateLimiterState> {
        &self.rate_limiter
    }

    pub(crate) fn attack_waves(&self) -> &Mutex<crate::ingress::attack_wave::AttackWaveState> {
        &self.attack_waves
    }

    pub(crate) fn unparseable_sql_counter(&self) -> &AtomicU64 {
        &self.unparseable_sql_count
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
            _ => self.next_event_id(),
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
            at.clone(),
            rule_id.clone(),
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
        if category == EventCategory::PromptInjection {
            self.correlate_attack_detection(
                &cfg,
                &rule_id,
                req.sink_package,
                req.service,
                req.request.as_ref(),
                None,
                req.actor.as_ref(),
                &at,
            );
        }
        outcome.verdict
    }

    /// Create a stateful streaming guardrail scanner backed by the current engine policy.
    pub fn new_stream_scanner(&self, direction: ScanDirection) -> crate::guardrails::StreamScanner {
        crate::guardrails::StreamScanner::new(self.config(), direction)
    }
}
