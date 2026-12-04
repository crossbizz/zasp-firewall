//! Parser and strict validator for `[ingress]` / `[access]` / `[blocked]` in `zasp-firewall.toml`.

use crate::config::{Config, RuleMode};
use crate::ingress::attack_wave::MAX_ATTACK_WAVE_WINDOW_SECS;
use crate::ingress::cidr::IpCidr;
use crate::ingress::rate_limit::{RateLimitKey, RateLimitRule, MAX_RATE_LIMIT_WINDOW_SECS};
use crate::policy_toml::helpers::{
    as_array, as_bool, as_int, as_str, as_table, non_empty_str, parse_rule_mode,
};
use crate::policy_toml::PolicyError;
use crate::toml_parser::{TomlTable, TomlValue};

pub(crate) fn apply_ingress_section(
    cfg: &mut Config,
    tbl: &TomlTable,
    section: &str,
) -> Result<(), PolicyError> {
    for (key, val) in tbl {
        match key.as_str() {
            "blocked_users" | "user_ids" => {
                let items = parse_non_empty_string_list(val, &format!("{section}.{key}"))?;
                for item in items {
                    if !cfg.ingress.blocked_users.contains(&item) {
                        cfg.ingress.blocked_users.push(item);
                    }
                }
            }
            "blocked_ips" | "ip_cidrs" => {
                let items = parse_non_empty_string_list(val, &format!("{section}.{key}"))?;
                for item in items {
                    IpCidr::parse_strict(&item).map_err(PolicyError::Validation)?;
                    if !cfg.ingress.blocked_ips.contains(&item) {
                        cfg.ingress.blocked_ips.push(item);
                    }
                }
            }
            "blocked_bots" | "bots" => {
                let items = parse_non_empty_string_list(val, &format!("{section}.{key}"))?;
                for item in items {
                    if !cfg.ingress.blocked_bots.contains(&item) {
                        cfg.ingress.blocked_bots.push(item);
                    }
                }
            }
            "block_known_scanners" => {
                cfg.ingress.block_known_scanners = as_bool(val, &format!("{section}.{key}"))?;
            }
            "trusted_proxies" => {
                let items = parse_non_empty_string_list(val, &format!("{section}.{key}"))?;
                for item in items {
                    IpCidr::parse_strict(&item).map_err(PolicyError::Validation)?;
                    if !cfg.ingress.trusted_proxies.contains(&item) {
                        cfg.ingress.trusted_proxies.push(item);
                    }
                }
            }
            "trust_forwarded_headers" => {
                cfg.ingress.trust_forwarded_headers = as_bool(val, &format!("{section}.{key}"))?;
            }
            "mode" => {
                let mode = parse_rule_mode(
                    as_str(val, &format!("{section}.mode"))?,
                    &format!("{section}.mode"),
                )?;
                if matches!(mode, RuleMode::Redact) {
                    return Err(PolicyError::Validation(format!(
                        "{section}.mode must be 'block', 'monitor', or 'off'"
                    )));
                }
                cfg.ingress.mode = Some(mode);
            }
            other => {
                return Err(PolicyError::Validation(format!(
                    "unknown key '{other}' in [{section}]"
                )));
            }
        }
    }
    Ok(())
}

fn parse_non_empty_string_list(val: &TomlValue, field: &str) -> Result<Vec<String>, PolicyError> {
    let arr = as_array(val, field)?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let s = non_empty_str(item, &format!("{field}[{idx}]"))?;
        out.push(s);
    }
    Ok(out)
}

pub(crate) fn apply_rate_limits_section(
    cfg: &mut Config,
    val: &TomlValue,
) -> Result<(), PolicyError> {
    let arr = as_array(val, "[[rate_limits]]")?;
    for (idx, item) in arr.iter().enumerate() {
        let label = format!("[[rate_limits]][{idx}]");
        let tbl = as_table(item, &label)?;
        let mut route: Option<String> = None;
        let mut method: Option<String> = None;
        let mut key = RateLimitKey::Ip;
        let mut max_requests: Option<u32> = None;
        let mut window_secs: Option<u64> = None;
        let mut mode: Option<RuleMode> = None;

        for (k, v) in tbl {
            match k.as_str() {
                "route" => route = Some(non_empty_str(v, &format!("{label}.route"))?),
                "method" => {
                    method =
                        Some(non_empty_str(v, &format!("{label}.method"))?.to_ascii_uppercase());
                }
                "key" => {
                    let raw = as_str(v, &format!("{label}.key"))?;
                    key = RateLimitKey::parse(raw).ok_or_else(|| {
                        PolicyError::Validation(format!(
                            "{label}.key must be 'ip', 'user', or 'ip_or_user', got '{raw}'"
                        ))
                    })?;
                }
                "max_requests" => {
                    let n = as_int(v, &format!("{label}.max_requests"))?;
                    if n < 1 || n > i64::from(u32::MAX) {
                        return Err(PolicyError::Validation(format!(
                            "{label}.max_requests must be >= 1"
                        )));
                    }
                    max_requests = Some(n as u32);
                }
                "window_secs" => {
                    let secs = as_int(v, &format!("{label}.window_secs"))?;
                    if secs < 1 || secs as u64 > MAX_RATE_LIMIT_WINDOW_SECS {
                        return Err(PolicyError::Validation(format!(
                            "{label}.window_secs must be in 1..={MAX_RATE_LIMIT_WINDOW_SECS}"
                        )));
                    }
                    window_secs = Some(secs as u64);
                }
                "mode" => {
                    let parsed = parse_rule_mode(
                        as_str(v, &format!("{label}.mode"))?,
                        &format!("{label}.mode"),
                    )?;
                    if matches!(parsed, RuleMode::Redact) {
                        return Err(PolicyError::Validation(format!(
                            "{label}.mode must be 'block', 'monitor', or 'off'"
                        )));
                    }
                    mode = Some(parsed);
                }
                other => {
                    return Err(PolicyError::Validation(format!(
                        "unknown key '{other}' in {label}"
                    )));
                }
            }
        }

        let rule = RateLimitRule {
            route: route
                .ok_or_else(|| PolicyError::Validation(format!("{label}.route is required")))?,
            method,
            key,
            max_requests: max_requests.ok_or_else(|| {
                PolicyError::Validation(format!("{label}.max_requests is required"))
            })?,
            window_secs: window_secs.ok_or_else(|| {
                PolicyError::Validation(format!("{label}.window_secs is required"))
            })?,
            mode,
        };
        rule.validate().map_err(PolicyError::Validation)?;
        cfg.rate_limits.push(rule);
    }
    Ok(())
}

pub(crate) fn apply_attack_wave_section(
    cfg: &mut Config,
    tbl: &TomlTable,
) -> Result<(), PolicyError> {
    for (key, val) in tbl {
        match key.as_str() {
            "enabled" => {
                cfg.attack_wave.enabled = as_bool(val, "attack_wave.enabled")?;
            }
            "mode" => {
                let parsed = parse_rule_mode(as_str(val, "attack_wave.mode")?, "attack_wave.mode")?;
                if matches!(parsed, RuleMode::Redact) {
                    return Err(PolicyError::Validation(
                        "attack_wave.mode must be 'monitor', 'block', or 'off'".to_string(),
                    ));
                }
                cfg.attack_wave.mode = parsed;
            }
            "threshold" => {
                let n = as_int(val, "attack_wave.threshold")?;
                if !(1..=100_000).contains(&n) {
                    return Err(PolicyError::Validation(
                        "attack_wave.threshold must be in 1..=100000".to_string(),
                    ));
                }
                cfg.attack_wave.threshold = n as u32;
            }
            "window_secs" => {
                let secs = as_int(val, "attack_wave.window_secs")?;
                if secs < 1 || secs as u64 > MAX_ATTACK_WAVE_WINDOW_SECS {
                    return Err(PolicyError::Validation(format!(
                        "attack_wave.window_secs must be in 1..={MAX_ATTACK_WAVE_WINDOW_SECS}"
                    )));
                }
                cfg.attack_wave.window_secs = secs as u64;
            }
            "cooldown_secs" => {
                let secs = as_int(val, "attack_wave.cooldown_secs")?;
                if secs < 1 || secs as u64 > MAX_ATTACK_WAVE_WINDOW_SECS {
                    return Err(PolicyError::Validation(format!(
                        "attack_wave.cooldown_secs must be in 1..={MAX_ATTACK_WAVE_WINDOW_SECS}"
                    )));
                }
                cfg.attack_wave.cooldown_secs = secs as u64;
            }
            other => {
                return Err(PolicyError::Validation(format!(
                    "unknown key '{other}' in [attack_wave]"
                )));
            }
        }
    }
    cfg.attack_wave
        .validate()
        .map_err(PolicyError::Validation)?;
    Ok(())
}
