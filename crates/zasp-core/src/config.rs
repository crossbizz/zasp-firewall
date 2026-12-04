//! Firewall policy and configuration model conforming to `spec/config.v1.schema.json`.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

/// Expected schema identifier for `config.v1`.
pub const CONFIG_SCHEMA_V1: &str = "zasp.firewall.config/v1";

/// Default bounded capacity for the in-core drop-oldest event ring buffer.
pub const DEFAULT_EVENT_BUFFER_CAPACITY: usize = 1_000;

/// Default per-check deadline budget in milliseconds (docs/design.md section 5.3).
pub const DEFAULT_CHECK_DEADLINE_MS: u64 = 25;

/// Default maximum classic sink payload length scanned in bytes (256 KB) to bound hot-path work.
pub const DEFAULT_MAX_PAYLOAD_SCAN_BYTES: usize = 256 * 1024;

/// Enforcement mode for a rule or global default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RuleMode {
    #[default]
    Block,
    Redact,
    Monitor,
    Off,
}

impl RuleMode {
    /// Parse a mode string (`block`, `redact`, `monitor`, `off`) case-insensitively.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "block" => Some(Self::Block),
            "redact" => Some(Self::Redact),
            "monitor" => Some(Self::Monitor),
            "off" => Some(Self::Off),
            _ => None,
        }
    }
}

/// Failure handling policy for a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FailureMode {
    #[default]
    Open,
    Closed,
}

/// Reporting verbosity mode. Defaults to `metadata_only` so no payload content leaves the process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ReportingMode {
    #[default]
    MetadataOnly,
    Full,
}

/// Per-rule policy settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulePolicy {
    pub mode: RuleMode,
    #[serde(default)]
    pub failure_mode: FailureMode,
}

impl RulePolicy {
    pub fn new(mode: RuleMode) -> Self {
        Self {
            mode,
            failure_mode: FailureMode::Open,
        }
    }
}

/// Criteria used to match a policy override.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverrideMatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sink_package: Option<String>,
}

impl OverrideMatch {
    /// Return `true` when at least one matcher field is populated.
    pub fn has_any(&self) -> bool {
        self.route.is_some()
            || self.method.is_some()
            || self.rule_id.is_some()
            || self.service.is_some()
            || self.role.is_some()
            || self.sink_package.is_some()
    }

    /// Return true when all specified criteria match the current check context.
    pub fn matches(
        &self,
        rule_id: &str,
        route: Option<&str>,
        service: Option<&str>,
        role: Option<&str>,
        sink_package: Option<&str>,
    ) -> bool {
        self.matches_with_method(rule_id, route, None, service, role, sink_package)
    }

    /// Return true when all specified criteria (including optional HTTP method) match.
    pub fn matches_with_method(
        &self,
        rule_id: &str,
        route: Option<&str>,
        method: Option<&str>,
        service: Option<&str>,
        role: Option<&str>,
        sink_package: Option<&str>,
    ) -> bool {
        if !self.has_any() {
            return false;
        }
        if let Some(expected) = &self.rule_id {
            if expected != rule_id {
                return false;
            }
        }
        if let Some(expected) = &self.route {
            if route != Some(expected.as_str()) {
                return false;
            }
        }
        if let Some(expected) = &self.method {
            let actual = method.map(|m| m.trim().to_ascii_uppercase());
            if actual.as_deref() != Some(expected.trim().to_ascii_uppercase().as_str()) {
                return false;
            }
        }
        if let Some(expected) = &self.service {
            if service != Some(expected.as_str()) {
                return false;
            }
        }
        if let Some(expected) = &self.role {
            if role != Some(expected.as_str()) {
                return false;
            }
        }
        if let Some(expected) = &self.sink_package {
            if sink_package != Some(expected.as_str()) {
                return false;
            }
        }
        true
    }
}

/// Conditional policy override.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyOverride {
    #[serde(rename = "match")]
    pub match_criteria: OverrideMatch,
    pub mode: RuleMode,
}

/// Reporting settings inside `Config`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportingConfig {
    #[serde(default)]
    pub mode: ReportingMode,
    #[serde(default = "default_heartbeat_seconds")]
    pub heartbeat_seconds: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
}

impl Default for ReportingConfig {
    fn default() -> Self {
        Self {
            mode: ReportingMode::MetadataOnly,
            heartbeat_seconds: default_heartbeat_seconds(),
            file_path: None,
        }
    }
}

fn default_schema() -> String {
    CONFIG_SCHEMA_V1.to_string()
}

fn default_enabled() -> bool {
    true
}

fn default_heartbeat_seconds() -> u32 {
    60
}

fn default_buffer_capacity() -> usize {
    DEFAULT_EVENT_BUFFER_CAPACITY
}

fn default_check_deadline_ms() -> u64 {
    DEFAULT_CHECK_DEADLINE_MS
}

fn default_max_payload_scan_bytes() -> usize {
    DEFAULT_MAX_PAYLOAD_SCAN_BYTES
}

fn default_ml_injection_threshold_bps() -> u16 {
    crate::ml_policy::DEFAULT_ML_INJECTION_THRESHOLD_BPS
}

/// Validation or deserialization failure for a `Config`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    InvalidJson(String),
    UnsupportedSchema(String),
    InvalidBufferCapacity,
    InvalidHeartbeatInterval,
    InvalidPayloadScanBudget,
    InvalidMlThreshold,
    InvalidIngressPolicy(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidJson(msg) => write!(f, "invalid config JSON: {msg}"),
            Self::UnsupportedSchema(schema) => write!(f, "unsupported config schema: {schema}"),
            Self::InvalidBufferCapacity => write!(f, "event_buffer_capacity must be >= 1"),
            Self::InvalidHeartbeatInterval => write!(f, "heartbeat_seconds must be >= 5"),
            Self::InvalidPayloadScanBudget => write!(f, "max_payload_scan_bytes must be >= 1"),
            Self::InvalidMlThreshold => {
                write!(f, "ml_injection_threshold_bps must be in 1..=10000")
            }
            Self::InvalidIngressPolicy(msg) => write!(f, "invalid ingress policy: {msg}"),
        }
    }
}

impl std::error::Error for ConfigError {}

/// Compiled firewall policy configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    #[serde(default = "default_schema")]
    pub schema: String,
    #[serde(default)]
    pub version: u64,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub kill_switch: bool,
    #[serde(default)]
    pub default_mode: RuleMode,
    #[serde(default)]
    pub rules: BTreeMap<String, RulePolicy>,
    #[serde(default)]
    pub overrides: Vec<PolicyOverride>,
    #[serde(default)]
    pub mcp: crate::mcp::McpConfig,
    #[serde(default)]
    pub ingress: crate::ingress::IngressConfig,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rate_limits: Vec<crate::ingress::rate_limit::RateLimitRule>,
    #[serde(default)]
    pub attack_wave: crate::ingress::attack_wave::AttackWaveConfig,
    #[serde(default)]
    pub tenant_idor: crate::detectors::tenant_idor::TenantIdorConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked: Option<crate::ingress::LegacyBlockedConfig>,
    #[serde(default)]
    pub reporting: ReportingConfig,
    #[serde(default = "default_buffer_capacity")]
    pub event_buffer_capacity: usize,
    #[serde(default = "default_check_deadline_ms")]
    pub check_deadline_ms: u64,
    #[serde(default = "default_max_payload_scan_bytes")]
    pub max_payload_scan_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_result_injection_mode: Option<RuleMode>,
    #[serde(default = "default_ml_injection_threshold_bps")]
    pub ml_injection_threshold_bps: u16,
}

impl Default for Config {
    fn default() -> Self {
        let mut rules = BTreeMap::new();
        // Secure-by-default rules per docs/implementation-plan.md section 0.
        for rule_id in [
            "sql_injection",
            "shell_injection",
            "path_traversal",
            "ssrf",
            "nosql_injection",
            "prototype_pollution",
        ] {
            rules.insert(rule_id.to_string(), RulePolicy::new(RuleMode::Block));
        }
        for rule_id in crate::guardrails::ALL_GUARDRAIL_RULES {
            if let Some(mode) = crate::guardrails::default_guardrail_mode(rule_id) {
                rules.insert(rule_id.to_string(), RulePolicy::new(mode));
            }
        }
        for rule_id in crate::mcp::ALL_MCP_RULES {
            rules.insert(rule_id.to_string(), RulePolicy::new(RuleMode::Block));
        }
        rules.insert(
            crate::ml_policy::ML_PROMPT_INJECTION_RULE_ID.to_string(),
            RulePolicy::new(RuleMode::Monitor),
        );
        Self {
            schema: default_schema(),
            version: 0,
            enabled: true,
            kill_switch: false,
            default_mode: RuleMode::Block,
            rules,
            overrides: Vec::new(),
            mcp: crate::mcp::McpConfig::default(),
            ingress: crate::ingress::IngressConfig::default(),
            rate_limits: Vec::new(),
            attack_wave: crate::ingress::attack_wave::AttackWaveConfig::default(),
            tenant_idor: crate::detectors::tenant_idor::TenantIdorConfig::default(),
            blocked: None,
            reporting: ReportingConfig::default(),
            event_buffer_capacity: DEFAULT_EVENT_BUFFER_CAPACITY,
            check_deadline_ms: DEFAULT_CHECK_DEADLINE_MS,
            max_payload_scan_bytes: DEFAULT_MAX_PAYLOAD_SCAN_BYTES,
            tool_result_injection_mode: None,
            ml_injection_threshold_bps: default_ml_injection_threshold_bps(),
        }
    }
}

impl Config {
    /// Parse and validate a `zasp.firewall.config/v1` JSON document.
    pub fn from_json(raw: &str) -> Result<Self, ConfigError> {
        let mut cfg: Self =
            serde_json::from_str(raw).map_err(|err| ConfigError::InvalidJson(err.to_string()))?;
        if let Some(legacy) = cfg.blocked.take() {
            cfg.ingress.merge_legacy_blocked(&legacy);
        }
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate structural invariants before applying a config swap.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.schema != CONFIG_SCHEMA_V1 {
            return Err(ConfigError::UnsupportedSchema(self.schema.clone()));
        }
        if self.event_buffer_capacity == 0 {
            return Err(ConfigError::InvalidBufferCapacity);
        }
        if self.reporting.heartbeat_seconds < 5 {
            return Err(ConfigError::InvalidHeartbeatInterval);
        }
        if self.max_payload_scan_bytes == 0 {
            return Err(ConfigError::InvalidPayloadScanBudget);
        }
        if self.ml_injection_threshold_bps == 0 || self.ml_injection_threshold_bps > 10_000 {
            return Err(ConfigError::InvalidMlThreshold);
        }
        self.ingress
            .validate()
            .map_err(ConfigError::InvalidIngressPolicy)?;
        for rule in &self.rate_limits {
            rule.validate().map_err(ConfigError::InvalidIngressPolicy)?;
        }
        self.attack_wave
            .validate()
            .map_err(ConfigError::InvalidIngressPolicy)?;
        self.tenant_idor
            .validate()
            .map_err(ConfigError::InvalidIngressPolicy)?;
        Ok(())
    }

    /// Return `true` when global enforcement is disabled via `enabled: false` or `kill_switch: true`.
    pub fn is_kill_switched(&self) -> bool {
        !self.enabled || self.kill_switch
    }

    /// Update or insert a single rule's mode.
    pub fn set_rule_mode(&mut self, rule_id: impl Into<String>, mode: RuleMode) {
        self.rules.insert(rule_id.into(), RulePolicy::new(mode));
    }

    /// Resolve the effective mode for `rule_id` under the given request metadata.
    pub fn effective_mode(
        &self,
        rule_id: &str,
        route: Option<&str>,
        service: Option<&str>,
        role: Option<&str>,
        sink_package: Option<&str>,
    ) -> RuleMode {
        self.effective_mode_with_method(rule_id, route, None, service, role, sink_package)
    }

    /// Resolve the effective mode for `rule_id`, including optional HTTP method matching.
    pub fn effective_mode_with_method(
        &self,
        rule_id: &str,
        route: Option<&str>,
        method: Option<&str>,
        service: Option<&str>,
        role: Option<&str>,
        sink_package: Option<&str>,
    ) -> RuleMode {
        if self.is_kill_switched() {
            return RuleMode::Off;
        }
        let mut override_mode: Option<RuleMode> = None;
        for ov in &self.overrides {
            if ov.match_criteria.matches_with_method(
                rule_id,
                route,
                method,
                service,
                role,
                sink_package,
            ) {
                override_mode = Some(ov.mode);
            }
        }
        if let Some(mode) = override_mode {
            return mode;
        }
        self.rules
            .get(rule_id)
            .map(|policy| policy.mode)
            .unwrap_or(self.default_mode)
    }
}
