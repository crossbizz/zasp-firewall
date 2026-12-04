//! Parser and strict validator for `[ingress]` / `[access]` / `[blocked]` in `zasp-firewall.toml`.

use crate::config::{Config, RuleMode};
use crate::ingress::cidr::IpCidr;
use crate::policy_toml::helpers::{as_array, as_bool, as_str, non_empty_str, parse_rule_mode};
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
