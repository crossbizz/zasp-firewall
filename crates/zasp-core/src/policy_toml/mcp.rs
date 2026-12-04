//! `[mcp]` section parsing for `zasp-firewall.toml`.

use super::helpers::{
    as_array, as_bool, as_str, as_string_list, as_table, non_empty_str, parse_risk_class,
    parse_risk_list, parse_tool_risk_map, parse_unapproved_policy,
};
use super::PolicyError;
use crate::config::Config;
use crate::mcp::{RegistryEntry, RegistryStatus, RolePolicy};
use crate::toml_parser::{TomlTable, TomlValue};
use std::collections::BTreeMap;

pub(crate) fn apply_mcp_section(cfg: &mut Config, tbl: &TomlTable) -> Result<(), PolicyError> {
    for (key, val) in tbl {
        match key.as_str() {
            "unapproved_servers" => {
                cfg.mcp.unapproved_servers =
                    parse_unapproved_policy(as_str(val, "mcp.unapproved_servers")?)?;
            }
            "denied_tool_risks" => {
                cfg.mcp.denied_tool_risks = parse_risk_list(val, "mcp.denied_tool_risks")?;
            }
            "max_risk" => {
                cfg.mcp.max_risk = Some(parse_risk_class(
                    as_str(val, "mcp.max_risk")?,
                    "mcp.max_risk",
                )?);
            }
            "default_deny" => cfg.mcp.default_deny = as_bool(val, "mcp.default_deny")?,
            "scan_descriptions" => {
                cfg.mcp.scan_descriptions = as_bool(val, "mcp.scan_descriptions")?;
            }
            "scan_arguments" => cfg.mcp.scan_arguments = as_bool(val, "mcp.scan_arguments")?,
            "tool_risks" => {
                let map_tbl = as_table(val, "mcp.tool_risks")?;
                cfg.mcp.tool_risks = parse_tool_risk_map(map_tbl, "mcp.tool_risks")?;
            }
            "registry" => {
                let arr = as_array(val, "mcp.registry")?;
                let mut entries = Vec::with_capacity(arr.len());
                for (idx, item) in arr.iter().enumerate() {
                    entries.push(parse_registry_entry(item, idx)?);
                }
                cfg.mcp.registry = entries;
            }
            "roles" => {
                let roles_tbl = as_table(val, "mcp.roles")?;
                for (role_name, role_val) in roles_tbl {
                    let rt = as_table(role_val, &format!("mcp.roles.{role_name}"))?;
                    let rp = parse_role_policy(rt, &format!("mcp.roles.{role_name}"))?;
                    cfg.mcp.roles.insert(role_name.clone(), rp);
                }
            }
            other => {
                return Err(PolicyError::Validation(format!(
                    "unknown key '{other}' in [mcp]"
                )));
            }
        }
    }
    Ok(())
}

fn parse_registry_entry(val: &TomlValue, idx: usize) -> Result<RegistryEntry, PolicyError> {
    let field = format!("mcp.registry[{idx}]");
    let tbl = as_table(val, &field)?;
    let mut identity: Option<String> = None;
    let mut status: Option<RegistryStatus> = None;
    let mut tool_risks = BTreeMap::new();

    for (k, v) in tbl {
        match k.as_str() {
            "identity" => identity = Some(non_empty_str(v, &format!("{field}.identity"))?),
            "status" => {
                let raw = as_str(v, &format!("{field}.status"))?;
                status = Some(match raw.trim().to_ascii_lowercase().as_str() {
                    "approved" => RegistryStatus::Approved,
                    "unapproved" => RegistryStatus::Unapproved,
                    "blocked" | "revoked" => RegistryStatus::Blocked,
                    _ => {
                        return Err(PolicyError::Validation(format!(
                            "{field}.status must be 'approved', 'unapproved', or 'blocked', got '{raw}'"
                        )));
                    }
                });
            }
            "tool_risks" => {
                let rt = as_table(v, &format!("{field}.tool_risks"))?;
                tool_risks = parse_tool_risk_map(rt, &format!("{field}.tool_risks"))?;
            }
            other => {
                return Err(PolicyError::Validation(format!(
                    "unknown key '{other}' in {field}"
                )));
            }
        }
    }

    Ok(RegistryEntry {
        identity: identity.ok_or_else(|| {
            PolicyError::Validation(format!("{field} missing required 'identity'"))
        })?,
        status: status
            .ok_or_else(|| PolicyError::Validation(format!("{field} missing required 'status'")))?,
        tool_risks,
    })
}

fn parse_role_policy(tbl: &TomlTable, field: &str) -> Result<RolePolicy, PolicyError> {
    let mut rp = RolePolicy::default();
    for (k, v) in tbl {
        match k.as_str() {
            "allow_tools" => rp.allow_tools = as_string_list(v, &format!("{field}.allow_tools"))?,
            "deny_tools" => rp.deny_tools = as_string_list(v, &format!("{field}.deny_tools"))?,
            "denied_tool_risks" => {
                rp.denied_tool_risks = parse_risk_list(v, &format!("{field}.denied_tool_risks"))?;
            }
            "max_risk" => {
                rp.max_risk = Some(parse_risk_class(
                    as_str(v, &format!("{field}.max_risk"))?,
                    &format!("{field}.max_risk"),
                )?);
            }
            "default_deny" => {
                rp.default_deny = Some(as_bool(v, &format!("{field}.default_deny"))?);
            }
            other => {
                return Err(PolicyError::Validation(format!(
                    "unknown key '{other}' in {field}"
                )));
            }
        }
    }
    Ok(rp)
}
