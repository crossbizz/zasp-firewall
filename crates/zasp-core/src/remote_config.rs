//! Strict remote `zasp.firewall.config/v1` JSON parser and validator (zero I/O, panic-free).

use crate::config::{
    Config, FailureMode, OverrideMatch, PolicyOverride, ReportingConfig, ReportingMode, RuleMode,
    RulePolicy, CONFIG_SCHEMA_V1,
};
use crate::detectors::tenant_idor::TenantIdorConfig;
use crate::engine::Engine;
use crate::ingress::attack_wave::AttackWaveConfig;
use crate::ingress::rate_limit::RateLimitRule;
use crate::ingress::{IngressConfig, LegacyBlockedConfig};
use crate::mcp::McpConfig;
use crate::policy_toml::PolicyError;
use serde_json::{Map, Value};
use std::collections::BTreeMap;

const MAX_CHECK_DEADLINE_MS: u64 = 60_000;
const MAX_EVENT_BUFFER_CAPACITY: usize = 100_000;
const MAX_PAYLOAD_SCAN_BYTES: usize = 10 * 1024 * 1024;

/// Strictly parse and validate a remote `zasp.firewall.config/v1` JSON document into a `Config`.
///
/// Rejects malformed JSON, missing required fields (`schema`, `version`, `enabled`,
/// `default_mode`, `rules`), or invalid field types/values without mutating engine state.
pub fn parse_remote_config_json(raw: &str) -> Result<Config, PolicyError> {
    let parsed: Value = serde_json::from_str(raw)
        .map_err(|err| PolicyError::Validation(format!("invalid JSON: {err}")))?;
    let root = parsed.as_object().ok_or_else(|| {
        PolicyError::Validation("remote config root must be a JSON object".into())
    })?;

    let schema = req_str(root, "schema")?;
    if schema != CONFIG_SCHEMA_V1 {
        return Err(PolicyError::Validation(format!(
            "unsupported schema '{schema}' (expected '{CONFIG_SCHEMA_V1}')"
        )));
    }
    let version = req_u64(root, "version")?;
    let enabled = req_bool(root, "enabled")?;
    let default_mode = parse_mode_value(
        root.get("default_mode").ok_or_else(|| {
            PolicyError::Validation("missing required field 'default_mode'".into())
        })?,
        "default_mode",
    )?;
    let kill_switch = match root.get("kill_switch") {
        None | Some(Value::Null) => false,
        Some(v) => v
            .as_bool()
            .ok_or_else(|| PolicyError::Validation("'kill_switch' must be a boolean".into()))?,
    };

    let mut cfg = Config {
        schema: CONFIG_SCHEMA_V1.to_string(),
        version,
        enabled,
        kill_switch,
        default_mode,
        rules: BTreeMap::new(),
        ..Config::default()
    };

    cfg.rules = parse_rules(root)?;
    if let Some(val) = root.get("overrides") {
        cfg.overrides = parse_overrides(val)?;
    }
    if let Some(val) = root.get("mcp") {
        if !val.is_null() {
            cfg.mcp = serde_json::from_value::<McpConfig>(val.clone())
                .map_err(|err| PolicyError::Validation(format!("invalid 'mcp' section: {err}")))?;
        }
    }
    if let Some(val) = root.get("ingress") {
        if !val.is_null() {
            cfg.ingress = serde_json::from_value::<IngressConfig>(val.clone()).map_err(|err| {
                PolicyError::Validation(format!("invalid 'ingress' section: {err}"))
            })?;
        }
    }
    if let Some(val) = root.get("blocked") {
        if !val.is_null() {
            let legacy =
                serde_json::from_value::<LegacyBlockedConfig>(val.clone()).map_err(|err| {
                    PolicyError::Validation(format!("invalid 'blocked' section: {err}"))
                })?;
            cfg.ingress.merge_legacy_blocked(&legacy);
        }
    }
    if let Some(val) = root.get("rate_limits") {
        if !val.is_null() {
            cfg.rate_limits =
                serde_json::from_value::<Vec<RateLimitRule>>(val.clone()).map_err(|err| {
                    PolicyError::Validation(format!("invalid 'rate_limits' section: {err}"))
                })?;
        }
    }
    if let Some(val) = root.get("attack_wave") {
        if !val.is_null() {
            cfg.attack_wave =
                serde_json::from_value::<AttackWaveConfig>(val.clone()).map_err(|err| {
                    PolicyError::Validation(format!("invalid 'attack_wave' section: {err}"))
                })?;
        }
    }
    if let Some(val) = root.get("tenant_idor") {
        if !val.is_null() {
            cfg.tenant_idor =
                serde_json::from_value::<TenantIdorConfig>(val.clone()).map_err(|err| {
                    PolicyError::Validation(format!("invalid 'tenant_idor' section: {err}"))
                })?;
        }
    }
    apply_guardrails_overrides(root, &mut cfg)?;
    apply_reporting_and_limits(root, &mut cfg)?;

    cfg.validate()?;
    Ok(cfg)
}

/// Strictly validate a remote `config.v1` JSON document and return normalized JSON.
pub fn validate_remote_config_json(raw: &str) -> Result<String, PolicyError> {
    let cfg = parse_remote_config_json(raw)?;
    serde_json::to_string(&cfg)
        .map_err(|err| PolicyError::Validation(format!("failed to serialize config: {err}")))
}

impl Engine {
    /// Strictly validate and atomically apply a remote `zasp.firewall.config/v1` JSON document.
    ///
    /// On any parse or validation error, the previous active policy remains intact.
    pub fn apply_remote_config_json(&self, raw_json: &str) -> Result<u64, PolicyError> {
        let cfg = parse_remote_config_json(raw_json)?;
        self.swap_config(cfg).map_err(PolicyError::from)
    }
}

fn req_str<'a>(obj: &'a Map<String, Value>, key: &str) -> Result<&'a str, PolicyError> {
    obj.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| PolicyError::Validation(format!("missing or non-string field '{key}'")))
}

fn req_bool(obj: &Map<String, Value>, key: &str) -> Result<bool, PolicyError> {
    obj.get(key)
        .and_then(Value::as_bool)
        .ok_or_else(|| PolicyError::Validation(format!("missing or non-boolean field '{key}'")))
}

fn req_u64(obj: &Map<String, Value>, key: &str) -> Result<u64, PolicyError> {
    obj.get(key).and_then(Value::as_u64).ok_or_else(|| {
        PolicyError::Validation(format!("missing or invalid unsigned integer field '{key}'"))
    })
}

fn parse_mode_value(val: &Value, field: &str) -> Result<RuleMode, PolicyError> {
    let raw = val
        .as_str()
        .ok_or_else(|| PolicyError::Validation(format!("'{field}' must be a mode string")))?;
    RuleMode::parse(raw)
        .ok_or_else(|| PolicyError::Validation(format!("invalid mode '{raw}' for '{field}'")))
}

fn parse_failure_mode(val: &Value, field: &str) -> Result<FailureMode, PolicyError> {
    let raw = val
        .as_str()
        .ok_or_else(|| PolicyError::Validation(format!("'{field}' must be a string")))?;
    match raw.trim().to_ascii_lowercase().as_str() {
        "open" => Ok(FailureMode::Open),
        "closed" => Ok(FailureMode::Closed),
        other => Err(PolicyError::Validation(format!(
            "invalid failure_mode '{other}' for '{field}'"
        ))),
    }
}

fn parse_rules(root: &Map<String, Value>) -> Result<BTreeMap<String, RulePolicy>, PolicyError> {
    let rules_obj = root
        .get("rules")
        .and_then(Value::as_object)
        .ok_or_else(|| PolicyError::Validation("missing or non-object field 'rules'".into()))?;
    let mut rules = BTreeMap::new();
    for (rule_id, entry) in rules_obj {
        if rule_id.trim().is_empty() {
            return Err(PolicyError::Validation("rule id must be non-empty".into()));
        }
        let obj = entry.as_object().ok_or_else(|| {
            PolicyError::Validation(format!("rules.{rule_id} must be a JSON object"))
        })?;
        let mode_val = obj.get("mode").ok_or_else(|| {
            PolicyError::Validation(format!("rules.{rule_id} missing required 'mode'"))
        })?;
        let mode = parse_mode_value(mode_val, &format!("rules.{rule_id}.mode"))?;
        let failure_mode = match obj.get("failure_mode") {
            None | Some(Value::Null) => FailureMode::Open,
            Some(v) => parse_failure_mode(v, &format!("rules.{rule_id}.failure_mode"))?,
        };
        rules.insert(rule_id.clone(), RulePolicy { mode, failure_mode });
    }
    Ok(rules)
}

fn parse_overrides(val: &Value) -> Result<Vec<PolicyOverride>, PolicyError> {
    if val.is_null() {
        return Ok(Vec::new());
    }
    let arr = val
        .as_array()
        .ok_or_else(|| PolicyError::Validation("'overrides' must be an array".into()))?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let obj = item.as_object().ok_or_else(|| {
            PolicyError::Validation(format!("overrides[{idx}] must be an object"))
        })?;
        let match_obj = obj.get("match").and_then(Value::as_object).ok_or_else(|| {
            PolicyError::Validation(format!("overrides[{idx}].match must be an object"))
        })?;
        let mode_val = obj.get("mode").ok_or_else(|| {
            PolicyError::Validation(format!("overrides[{idx}] missing required 'mode'"))
        })?;
        let mode = parse_mode_value(mode_val, &format!("overrides[{idx}].mode"))?;
        let criteria = OverrideMatch {
            route: opt_non_empty_str(match_obj, "route", idx)?,
            method: opt_non_empty_str(match_obj, "method", idx)?,
            rule_id: opt_non_empty_str(match_obj, "rule_id", idx)?,
            service: opt_non_empty_str(match_obj, "service", idx)?,
            role: opt_non_empty_str(match_obj, "role", idx)?,
            sink_package: opt_non_empty_str(match_obj, "sink_package", idx)?,
        };
        if !criteria.has_any() {
            return Err(PolicyError::Validation(format!(
                "overrides[{idx}].match must specify at least one criterion"
            )));
        }
        out.push(PolicyOverride {
            match_criteria: criteria,
            mode,
        });
    }
    Ok(out)
}

fn opt_non_empty_str(
    obj: &Map<String, Value>,
    field: &str,
    idx: usize,
) -> Result<Option<String>, PolicyError> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let s = v.as_str().ok_or_else(|| {
                PolicyError::Validation(format!("overrides[{idx}].match.{field} must be a string"))
            })?;
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Err(PolicyError::Validation(format!(
                    "overrides[{idx}].match.{field} must be non-empty"
                )));
            }
            Ok(Some(trimmed.to_string()))
        }
    }
}

fn apply_guardrails_overrides(
    root: &Map<String, Value>,
    cfg: &mut Config,
) -> Result<(), PolicyError> {
    if let Some(val) = root.get("tool_result_injection_mode") {
        if !val.is_null() {
            cfg.tool_result_injection_mode =
                Some(parse_mode_value(val, "tool_result_injection_mode")?);
        }
    }
    if let Some(val) = root.get("ml_injection_threshold_bps") {
        if !val.is_null() {
            cfg.ml_injection_threshold_bps = parse_bps(val, "ml_injection_threshold_bps")?;
        }
    }
    if let Some(val) = root.get("guardrails") {
        if !val.is_null() {
            let obj = val
                .as_object()
                .ok_or_else(|| PolicyError::Validation("'guardrails' must be an object".into()))?;
            if let Some(v) = obj.get("tool_result_injection_mode") {
                if !v.is_null() {
                    cfg.tool_result_injection_mode = Some(parse_mode_value(
                        v,
                        "guardrails.tool_result_injection_mode",
                    )?);
                }
            }
            if let Some(v) = obj.get("ml_injection_threshold_bps") {
                if !v.is_null() {
                    cfg.ml_injection_threshold_bps =
                        parse_bps(v, "guardrails.ml_injection_threshold_bps")?;
                }
            } else if let Some(v) = obj.get("ml_injection_threshold") {
                if !v.is_null() {
                    let f = v.as_f64().ok_or_else(|| {
                        PolicyError::Validation(
                            "'guardrails.ml_injection_threshold' must be a number".into(),
                        )
                    })?;
                    if !f.is_finite() || f <= 0.0 || f > 1.0 {
                        return Err(PolicyError::Validation(
                            "'guardrails.ml_injection_threshold' must be in (0.0, 1.0]".into(),
                        ));
                    }
                    let bps = (f * 10_000.0).round() as u64;
                    cfg.ml_injection_threshold_bps = bps.clamp(1, 10_000) as u16;
                }
            }
        }
    }
    Ok(())
}

fn parse_bps(val: &Value, field: &str) -> Result<u16, PolicyError> {
    let n = val.as_u64().ok_or_else(|| {
        PolicyError::Validation(format!("'{field}' must be an integer in 1..=10000"))
    })?;
    if n == 0 || n > 10_000 {
        return Err(PolicyError::Validation(format!(
            "'{field}' must be in 1..=10000"
        )));
    }
    Ok(n as u16)
}

fn apply_reporting_and_limits(
    root: &Map<String, Value>,
    cfg: &mut Config,
) -> Result<(), PolicyError> {
    if let Some(val) = root.get("reporting") {
        if !val.is_null() {
            let obj = val
                .as_object()
                .ok_or_else(|| PolicyError::Validation("'reporting' must be an object".into()))?;
            let mut rep = ReportingConfig::default();
            if let Some(v) = obj.get("mode") {
                if !v.is_null() {
                    let raw = v.as_str().ok_or_else(|| {
                        PolicyError::Validation("'reporting.mode' must be a string".into())
                    })?;
                    rep.mode = match raw.trim().to_ascii_lowercase().as_str() {
                        "metadata_only" => ReportingMode::MetadataOnly,
                        "full" => ReportingMode::Full,
                        other => {
                            return Err(PolicyError::Validation(format!(
                                "invalid reporting.mode '{other}'"
                            )));
                        }
                    };
                }
            }
            if let Some(v) = obj.get("heartbeat_seconds") {
                if !v.is_null() {
                    let secs = v.as_u64().ok_or_else(|| {
                        PolicyError::Validation(
                            "'reporting.heartbeat_seconds' must be a positive integer".into(),
                        )
                    })?;
                    if !(5..=3600).contains(&secs) {
                        return Err(PolicyError::Validation(
                            "'reporting.heartbeat_seconds' must be in 5..=3600".into(),
                        ));
                    }
                    rep.heartbeat_seconds = secs as u32;
                }
            }
            if let Some(v) = obj.get("file_path") {
                if !v.is_null() {
                    let path = v.as_str().ok_or_else(|| {
                        PolicyError::Validation("'reporting.file_path' must be a string".into())
                    })?;
                    if !path.trim().is_empty() {
                        rep.file_path = Some(path.trim().to_string());
                    }
                }
            }
            cfg.reporting = rep;
        }
    }
    if let Some(val) = root.get("check_deadline_ms") {
        if !val.is_null() {
            let ms = val.as_u64().ok_or_else(|| {
                PolicyError::Validation("'check_deadline_ms' must be a positive integer".into())
            })?;
            if ms == 0 || ms > MAX_CHECK_DEADLINE_MS {
                return Err(PolicyError::Validation(format!(
                    "'check_deadline_ms' must be in 1..={MAX_CHECK_DEADLINE_MS}"
                )));
            }
            cfg.check_deadline_ms = ms;
        }
    }
    if let Some(val) = root.get("event_buffer_capacity") {
        if !val.is_null() {
            let cap = val.as_u64().ok_or_else(|| {
                PolicyError::Validation("'event_buffer_capacity' must be a positive integer".into())
            })?;
            if cap == 0 || cap as usize > MAX_EVENT_BUFFER_CAPACITY {
                return Err(PolicyError::Validation(format!(
                    "'event_buffer_capacity' must be in 1..={MAX_EVENT_BUFFER_CAPACITY}"
                )));
            }
            cfg.event_buffer_capacity = cap as usize;
        }
    }
    if let Some(val) = root.get("max_payload_scan_bytes") {
        if !val.is_null() {
            let bytes = val.as_u64().ok_or_else(|| {
                PolicyError::Validation(
                    "'max_payload_scan_bytes' must be a positive integer".into(),
                )
            })?;
            if bytes == 0 || bytes as usize > MAX_PAYLOAD_SCAN_BYTES {
                return Err(PolicyError::Validation(format!(
                    "'max_payload_scan_bytes' must be in 1..={MAX_PAYLOAD_SCAN_BYTES}"
                )));
            }
            cfg.max_payload_scan_bytes = bytes as usize;
        }
    }
    Ok(())
}
