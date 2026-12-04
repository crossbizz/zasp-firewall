//! Local `zasp-firewall.toml` policy parser and strict validator (zero I/O, panic-free).

mod helpers;
mod ingress;
mod mcp;
mod tenant_idor;

use crate::config::{
    Config, ConfigError, OverrideMatch, PolicyOverride, ReportingMode, RuleMode, RulePolicy,
};
use crate::toml_parser::{parse_toml, TomlParseError, TomlTable, TomlValue};
use helpers::{
    as_array, as_bool, as_f64, as_int, as_str, as_table, non_empty_str, parse_firewall_mode,
    parse_rule_mode, parse_rule_policy_table,
};
use ingress::{apply_attack_wave_section, apply_ingress_section, apply_rate_limits_section};
use mcp::apply_mcp_section;
use std::fmt;
use tenant_idor::apply_tenant_idor_section;

const MAX_CHECK_DEADLINE_MS: i64 = 60_000;
const MAX_EVENT_BUFFER_CAPACITY: i64 = 100_000;
const MAX_PAYLOAD_SCAN_BYTES: i64 = 10 * 1024 * 1024;

/// Structured validation or parse error returned when compiling `zasp-firewall.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    Syntax(TomlParseError),
    Validation(String),
    Config(ConfigError),
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax(err) => write!(f, "{err}"),
            Self::Validation(msg) => write!(f, "invalid policy: {msg}"),
            Self::Config(err) => write!(f, "invalid policy config: {err}"),
        }
    }
}

impl std::error::Error for PolicyError {}

impl From<TomlParseError> for PolicyError {
    fn from(value: TomlParseError) -> Self {
        Self::Syntax(value)
    }
}

impl From<ConfigError> for PolicyError {
    fn from(value: ConfigError) -> Self {
        Self::Config(value)
    }
}

/// Parse and strictly validate a `zasp-firewall.toml` document into a `Config`.
pub fn parse_policy_toml(raw: &str) -> Result<Config, PolicyError> {
    parse_policy_toml_with_fallback_mode(raw, None)
}

/// Parse `zasp-firewall.toml`, applying `fallback_mode` only when `[firewall].mode` is omitted.
pub fn parse_policy_toml_with_fallback_mode(
    raw: &str,
    fallback_mode: Option<RuleMode>,
) -> Result<Config, PolicyError> {
    let root = parse_toml(raw)?;
    let mut cfg = Config::default();

    for key in root.keys() {
        if !matches!(
            key.as_str(),
            "firewall"
                | "rules"
                | "guardrails"
                | "exceptions"
                | "overrides"
                | "mcp"
                | "ingress"
                | "access"
                | "blocked"
                | "rate_limits"
                | "attack_wave"
                | "tenant_idor"
                | "reporting"
                | "limits"
        ) {
            return Err(PolicyError::Validation(format!(
                "unknown top-level section '[{key}]'"
            )));
        }
    }

    let mut explicit_firewall_mode = false;
    if let Some(val) = root.get("firewall") {
        let tbl = as_table(val, "[firewall]")?;
        explicit_firewall_mode = apply_firewall_section(&mut cfg, tbl)?;
    }

    if !explicit_firewall_mode {
        if let Some(mode) = fallback_mode {
            apply_global_mode(&mut cfg, mode)?;
        }
    }

    if let Some(val) = root.get("rules") {
        apply_rules_table(&mut cfg, as_table(val, "[rules]")?, "[rules]", "")?;
    }
    if let Some(val) = root.get("guardrails") {
        apply_guardrails_section(&mut cfg, as_table(val, "[guardrails]")?)?;
    }
    if let Some(val) = root.get("exceptions") {
        apply_exceptions_section(&mut cfg, val, "[[exceptions]]")?;
    }
    if let Some(val) = root.get("overrides") {
        apply_exceptions_section(&mut cfg, val, "[[overrides]]")?;
    }
    if let Some(val) = root.get("mcp") {
        apply_mcp_section(&mut cfg, as_table(val, "[mcp]")?)?;
    }
    if let Some(val) = root.get("ingress") {
        apply_ingress_section(&mut cfg, as_table(val, "[ingress]")?, "ingress")?;
    }
    if let Some(val) = root.get("access") {
        apply_ingress_section(&mut cfg, as_table(val, "[access]")?, "access")?;
    }
    if let Some(val) = root.get("blocked") {
        apply_ingress_section(&mut cfg, as_table(val, "[blocked]")?, "blocked")?;
    }
    if let Some(val) = root.get("rate_limits") {
        apply_rate_limits_section(&mut cfg, val)?;
    }
    if let Some(val) = root.get("attack_wave") {
        apply_attack_wave_section(&mut cfg, as_table(val, "[attack_wave]")?)?;
    }
    if let Some(val) = root.get("tenant_idor") {
        apply_tenant_idor_section(&mut cfg, as_table(val, "[tenant_idor]")?)?;
    }
    if let Some(val) = root.get("reporting") {
        apply_reporting_section(&mut cfg, as_table(val, "[reporting]")?)?;
    }
    if let Some(val) = root.get("limits") {
        apply_limits_section(&mut cfg, as_table(val, "[limits]")?)?;
    }

    cfg.validate()?;
    Ok(cfg)
}

/// Validate a `zasp-firewall.toml` document and return normalized `config.v1` JSON.
pub fn validate_policy_toml(raw: &str) -> Result<String, PolicyError> {
    let cfg = parse_policy_toml(raw)?;
    serde_json::to_string(&cfg)
        .map_err(|err| PolicyError::Validation(format!("failed to serialize config: {err}")))
}

impl crate::engine::Engine {
    /// Parse, validate, and atomically swap a `zasp-firewall.toml` policy document.
    ///
    /// Leaves the previous policy completely untouched on syntax or validation error.
    pub fn apply_policy_toml(&self, toml_str: &str) -> Result<u64, PolicyError> {
        self.apply_policy_toml_with_fallback(toml_str, None)
    }

    /// Parse and swap `zasp-firewall.toml`, using `fallback_mode` if `[firewall].mode` is omitted.
    pub fn apply_policy_toml_with_fallback(
        &self,
        toml_str: &str,
        fallback_mode: Option<RuleMode>,
    ) -> Result<u64, PolicyError> {
        let mut cfg = parse_policy_toml_with_fallback_mode(toml_str, fallback_mode)?;
        if cfg.version == 0 {
            cfg.version = self.config().version.saturating_add(1);
        }
        Ok(self.swap_config(cfg)?)
    }

    /// Serialize the active compiled `Config` as `config.v1` JSON.
    pub fn config_json(&self) -> String {
        let cfg = self.config();
        serde_json::to_string(cfg.as_ref()).unwrap_or_else(|_| "{}".to_string())
    }
}

fn apply_firewall_section(cfg: &mut Config, tbl: &TomlTable) -> Result<bool, PolicyError> {
    let mut explicit_mode = false;
    for (key, val) in tbl {
        match key.as_str() {
            "mode" => {
                let mode = parse_firewall_mode(as_str(val, "firewall.mode")?)?;
                apply_global_mode(cfg, mode)?;
                explicit_mode = true;
            }
            "enabled" => {
                let enabled = as_bool(val, "firewall.enabled")?;
                cfg.enabled = enabled;
                if !enabled {
                    cfg.kill_switch = true;
                }
            }
            "kill_switch" => {
                let ks = as_bool(val, "firewall.kill_switch")?;
                cfg.kill_switch = ks;
                if ks {
                    cfg.enabled = false;
                }
            }
            "version" => {
                let ver = as_int(val, "firewall.version")?;
                if ver < 0 {
                    return Err(PolicyError::Validation(
                        "firewall.version must be >= 0".to_string(),
                    ));
                }
                cfg.version = ver as u64;
            }
            other => {
                return Err(PolicyError::Validation(format!(
                    "unknown key '{other}' in [firewall]"
                )));
            }
        }
    }
    Ok(explicit_mode)
}

fn apply_global_mode(cfg: &mut Config, mode: RuleMode) -> Result<(), PolicyError> {
    match mode {
        RuleMode::Off => {
            cfg.enabled = false;
            cfg.kill_switch = true;
            cfg.default_mode = RuleMode::Off;
            for policy in cfg.rules.values_mut() {
                policy.mode = RuleMode::Off;
            }
        }
        RuleMode::Monitor => {
            cfg.enabled = true;
            cfg.kill_switch = false;
            cfg.default_mode = RuleMode::Monitor;
            for policy in cfg.rules.values_mut() {
                policy.mode = RuleMode::Monitor;
            }
        }
        RuleMode::Block => {
            cfg.enabled = true;
            cfg.kill_switch = false;
            cfg.default_mode = RuleMode::Block;
            cfg.rules = Config::default().rules;
        }
        RuleMode::Redact => {
            return Err(PolicyError::Validation(
                "firewall.mode must be 'block', 'monitor', or 'off'".to_string(),
            ));
        }
    }
    Ok(())
}

fn apply_rules_table(
    cfg: &mut Config,
    tbl: &TomlTable,
    section: &str,
    prefix: &str,
) -> Result<(), PolicyError> {
    for (key, val) in tbl {
        let full_key = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };
        match val {
            TomlValue::String(mode_raw) => {
                let mode = parse_rule_mode(mode_raw, &format!("{section}.{full_key}"))?;
                cfg.rules.insert(full_key, RulePolicy::new(mode));
            }
            TomlValue::Table(sub) => {
                if sub.contains_key("mode") || sub.contains_key("failure_mode") {
                    let policy = parse_rule_policy_table(sub, &format!("{section}.{full_key}"))?;
                    cfg.rules.insert(full_key, policy);
                } else {
                    apply_rules_table(cfg, sub, section, &full_key)?;
                }
            }
            _ => {
                return Err(PolicyError::Validation(format!(
                    "{section}.{full_key} must be a mode string or inline policy table"
                )));
            }
        }
    }
    Ok(())
}

fn apply_guardrails_section(cfg: &mut Config, tbl: &TomlTable) -> Result<(), PolicyError> {
    for (key, val) in tbl {
        match key.as_str() {
            "tool_result_injection_mode" => {
                let raw = as_str(val, "guardrails.tool_result_injection_mode")?;
                cfg.tool_result_injection_mode = Some(parse_rule_mode(
                    raw,
                    "guardrails.tool_result_injection_mode",
                )?);
            }
            "ml_injection_threshold" => {
                let f = as_f64(val, "guardrails.ml_injection_threshold")?;
                if !(f > 0.0 && f <= 1.0) {
                    return Err(PolicyError::Validation(
                        "guardrails.ml_injection_threshold must be in (0.0, 1.0]".to_string(),
                    ));
                }
                let bps = (f * 10_000.0).round() as u16;
                if bps == 0 || bps > 10_000 {
                    return Err(PolicyError::Validation(
                        "guardrails.ml_injection_threshold out of range".to_string(),
                    ));
                }
                cfg.ml_injection_threshold_bps = bps;
            }
            "ml_injection_threshold_bps" => {
                let bps = as_int(val, "guardrails.ml_injection_threshold_bps")?;
                if !(1..=10_000).contains(&bps) {
                    return Err(PolicyError::Validation(
                        "guardrails.ml_injection_threshold_bps must be in 1..=10000".to_string(),
                    ));
                }
                cfg.ml_injection_threshold_bps = bps as u16;
            }
            _ => {
                let mut single = TomlTable::new();
                single.insert(key.clone(), val.clone());
                apply_rules_table(cfg, &single, "[guardrails]", "")?;
            }
        }
    }
    Ok(())
}

fn apply_exceptions_section(
    cfg: &mut Config,
    val: &TomlValue,
    label: &str,
) -> Result<(), PolicyError> {
    let arr = as_array(val, label)?;
    for (idx, item) in arr.iter().enumerate() {
        let entry_label = format!("{label}[{idx}]");
        let tbl = as_table(item, &entry_label)?;
        let mut criteria = OverrideMatch::default();
        let mut mode = RuleMode::Off;
        for (k, v) in tbl {
            match k.as_str() {
                "route" => {
                    criteria.route = Some(non_empty_str(v, &format!("{entry_label}.route"))?)
                }
                "method" => {
                    criteria.method = Some(
                        non_empty_str(v, &format!("{entry_label}.method"))?.to_ascii_uppercase(),
                    );
                }
                "rule" | "rule_id" => {
                    criteria.rule_id = Some(non_empty_str(v, &format!("{entry_label}.{k}"))?);
                }
                "service" => {
                    criteria.service = Some(non_empty_str(v, &format!("{entry_label}.service"))?);
                }
                "role" => criteria.role = Some(non_empty_str(v, &format!("{entry_label}.role"))?),
                "sink_package" => {
                    criteria.sink_package =
                        Some(non_empty_str(v, &format!("{entry_label}.sink_package"))?);
                }
                "mode" => {
                    mode = parse_rule_mode(
                        as_str(v, &format!("{entry_label}.mode"))?,
                        &format!("{entry_label}.mode"),
                    )?;
                }
                other => {
                    return Err(PolicyError::Validation(format!(
                        "unknown key '{other}' in {entry_label}"
                    )));
                }
            }
        }
        if !criteria.has_any() {
            return Err(PolicyError::Validation(format!(
                "{entry_label} must specify at least one match criterion"
            )));
        }
        cfg.overrides.push(PolicyOverride {
            match_criteria: criteria,
            mode,
        });
    }
    Ok(())
}

fn apply_reporting_section(cfg: &mut Config, tbl: &TomlTable) -> Result<(), PolicyError> {
    for (key, val) in tbl {
        match key.as_str() {
            "mode" => {
                let raw = as_str(val, "reporting.mode")?;
                cfg.reporting.mode = match raw.trim().to_ascii_lowercase().as_str() {
                    "metadata_only" => ReportingMode::MetadataOnly,
                    "full" => ReportingMode::Full,
                    _ => {
                        return Err(PolicyError::Validation(format!(
                            "reporting.mode must be 'metadata_only' or 'full', got '{raw}'"
                        )));
                    }
                };
            }
            "heartbeat_seconds" => {
                let secs = as_int(val, "reporting.heartbeat_seconds")?;
                if !(5..=86_400).contains(&secs) {
                    return Err(PolicyError::Validation(
                        "reporting.heartbeat_seconds must be in 5..=86400".to_string(),
                    ));
                }
                cfg.reporting.heartbeat_seconds = secs as u32;
            }
            "file_path" | "log_file" => {
                cfg.reporting.file_path = Some(non_empty_str(val, &format!("reporting.{key}"))?);
            }
            other => {
                return Err(PolicyError::Validation(format!(
                    "unknown key '{other}' in [reporting]"
                )));
            }
        }
    }
    Ok(())
}

fn apply_limits_section(cfg: &mut Config, tbl: &TomlTable) -> Result<(), PolicyError> {
    for (key, val) in tbl {
        match key.as_str() {
            "check_deadline_ms" => {
                let ms = as_int(val, "limits.check_deadline_ms")?;
                if !(1..=MAX_CHECK_DEADLINE_MS).contains(&ms) {
                    return Err(PolicyError::Validation(format!(
                        "limits.check_deadline_ms must be in 1..={MAX_CHECK_DEADLINE_MS}"
                    )));
                }
                cfg.check_deadline_ms = ms as u64;
            }
            "event_buffer_capacity" => {
                let cap = as_int(val, "limits.event_buffer_capacity")?;
                if !(1..=MAX_EVENT_BUFFER_CAPACITY).contains(&cap) {
                    return Err(PolicyError::Validation(format!(
                        "limits.event_buffer_capacity must be in 1..={MAX_EVENT_BUFFER_CAPACITY}"
                    )));
                }
                cfg.event_buffer_capacity = cap as usize;
            }
            "max_payload_scan_bytes" => {
                let lim = as_int(val, "limits.max_payload_scan_bytes")?;
                if !(1024..=MAX_PAYLOAD_SCAN_BYTES).contains(&lim) {
                    return Err(PolicyError::Validation(format!(
                        "limits.max_payload_scan_bytes must be in 1024..={MAX_PAYLOAD_SCAN_BYTES}"
                    )));
                }
                cfg.max_payload_scan_bytes = lim as usize;
            }
            other => {
                return Err(PolicyError::Validation(format!(
                    "unknown key '{other}' in [limits]"
                )));
            }
        }
    }
    Ok(())
}
