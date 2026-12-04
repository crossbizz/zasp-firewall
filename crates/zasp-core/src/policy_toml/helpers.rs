//! Typed TOML value extraction and enum parsing helpers for `policy_toml`.

use super::PolicyError;
use crate::config::{FailureMode, RuleMode, RulePolicy};
use crate::mcp::{ToolRiskClass, UnapprovedServerPolicy};
use crate::toml_parser::{TomlTable, TomlValue};
use std::collections::BTreeMap;

pub(crate) fn parse_firewall_mode(raw: &str) -> Result<RuleMode, PolicyError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "block" => Ok(RuleMode::Block),
        "monitor" => Ok(RuleMode::Monitor),
        "off" => Ok(RuleMode::Off),
        _ => Err(PolicyError::Validation(format!(
            "firewall.mode must be 'block', 'monitor', or 'off', got '{raw}'"
        ))),
    }
}

pub(crate) fn parse_rule_mode(raw: &str, field: &str) -> Result<RuleMode, PolicyError> {
    RuleMode::parse(raw).ok_or_else(|| {
        PolicyError::Validation(format!(
            "{field} must be 'block', 'redact', 'monitor', or 'off', got '{raw}'"
        ))
    })
}

pub(crate) fn parse_rule_policy_table(
    tbl: &TomlTable,
    field: &str,
) -> Result<RulePolicy, PolicyError> {
    let mut mode: Option<RuleMode> = None;
    let mut failure_mode = FailureMode::Open;
    for (k, v) in tbl {
        match k.as_str() {
            "mode" => {
                mode = Some(parse_rule_mode(
                    as_str(v, &format!("{field}.mode"))?,
                    &format!("{field}.mode"),
                )?);
            }
            "failure_mode" => {
                let raw = as_str(v, &format!("{field}.failure_mode"))?;
                failure_mode = match raw.trim().to_ascii_lowercase().as_str() {
                    "open" => FailureMode::Open,
                    "closed" => FailureMode::Closed,
                    _ => {
                        return Err(PolicyError::Validation(format!(
                            "{field}.failure_mode must be 'open' or 'closed', got '{raw}'"
                        )));
                    }
                };
            }
            other => {
                return Err(PolicyError::Validation(format!(
                    "unknown key '{other}' in {field}"
                )));
            }
        }
    }
    let Some(resolved_mode) = mode else {
        return Err(PolicyError::Validation(format!(
            "{field} must specify 'mode'"
        )));
    };
    Ok(RulePolicy {
        mode: resolved_mode,
        failure_mode,
    })
}

pub(crate) fn parse_unapproved_policy(raw: &str) -> Result<UnapprovedServerPolicy, PolicyError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "allow" => Ok(UnapprovedServerPolicy::Allow),
        "monitor" => Ok(UnapprovedServerPolicy::Monitor),
        "refuse" | "block" | "deny" => Ok(UnapprovedServerPolicy::Refuse),
        _ => Err(PolicyError::Validation(format!(
            "mcp.unapproved_servers must be 'allow', 'monitor', or 'refuse', got '{raw}'"
        ))),
    }
}

pub(crate) fn parse_risk_class(raw: &str, field: &str) -> Result<ToolRiskClass, PolicyError> {
    ToolRiskClass::parse(raw).ok_or_else(|| {
        PolicyError::Validation(format!("{field} contains unknown tool risk class '{raw}'"))
    })
}

pub(crate) fn parse_risk_list(
    val: &TomlValue,
    field: &str,
) -> Result<Vec<ToolRiskClass>, PolicyError> {
    let arr = as_array(val, field)?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(parse_risk_class(as_str(item, field)?, field)?);
    }
    Ok(out)
}

pub(crate) fn parse_tool_risk_map(
    tbl: &TomlTable,
    field: &str,
) -> Result<BTreeMap<String, ToolRiskClass>, PolicyError> {
    let mut out = BTreeMap::new();
    for (k, v) in tbl {
        out.insert(
            k.clone(),
            parse_risk_class(as_str(v, &format!("{field}.{k}"))?, &format!("{field}.{k}"))?,
        );
    }
    Ok(out)
}

pub(crate) fn as_table<'a>(val: &'a TomlValue, field: &str) -> Result<&'a TomlTable, PolicyError> {
    match val {
        TomlValue::Table(t) => Ok(t),
        _ => Err(PolicyError::Validation(format!("{field} must be a table"))),
    }
}

pub(crate) fn as_array<'a>(
    val: &'a TomlValue,
    field: &str,
) -> Result<&'a [TomlValue], PolicyError> {
    match val {
        TomlValue::Array(a) => Ok(a.as_slice()),
        _ => Err(PolicyError::Validation(format!("{field} must be an array"))),
    }
}

pub(crate) fn as_str<'a>(val: &'a TomlValue, field: &str) -> Result<&'a str, PolicyError> {
    match val {
        TomlValue::String(s) => Ok(s.as_str()),
        _ => Err(PolicyError::Validation(format!("{field} must be a string"))),
    }
}

pub(crate) fn non_empty_str(val: &TomlValue, field: &str) -> Result<String, PolicyError> {
    let s = as_str(val, field)?.trim();
    if s.is_empty() {
        return Err(PolicyError::Validation(format!(
            "{field} must not be empty"
        )));
    }
    Ok(s.to_string())
}

pub(crate) fn as_bool(val: &TomlValue, field: &str) -> Result<bool, PolicyError> {
    match val {
        TomlValue::Bool(b) => Ok(*b),
        _ => Err(PolicyError::Validation(format!(
            "{field} must be a boolean"
        ))),
    }
}

pub(crate) fn as_int(val: &TomlValue, field: &str) -> Result<i64, PolicyError> {
    match val {
        TomlValue::Integer(n) => Ok(*n),
        _ => Err(PolicyError::Validation(format!(
            "{field} must be an integer"
        ))),
    }
}

pub(crate) fn as_f64(val: &TomlValue, field: &str) -> Result<f64, PolicyError> {
    match val {
        TomlValue::Float(f) => Ok(*f),
        TomlValue::Integer(n) => Ok(*n as f64),
        _ => Err(PolicyError::Validation(format!("{field} must be a number"))),
    }
}

pub(crate) fn as_string_list(val: &TomlValue, field: &str) -> Result<Vec<String>, PolicyError> {
    let arr = as_array(val, field)?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(non_empty_str(item, field)?);
    }
    Ok(out)
}
