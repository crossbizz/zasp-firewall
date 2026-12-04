//! TOML parsing for `[tenant_idor]` policy configuration.

use crate::config::{Config, RuleMode};
use crate::detectors::tenant_idor::ProtectedTable;
use crate::policy_toml::helpers::{as_array, as_str, parse_rule_mode};
use crate::policy_toml::PolicyError;
use crate::toml_parser::{TomlTable, TomlValue};

pub(crate) fn apply_tenant_idor_section(
    cfg: &mut Config,
    tbl: &TomlTable,
) -> Result<(), PolicyError> {
    for (key, val) in tbl {
        match key.as_str() {
            "mode" => {
                let parsed = parse_rule_mode(as_str(val, "tenant_idor.mode")?, "tenant_idor.mode")?;
                if matches!(parsed, RuleMode::Redact) {
                    return Err(PolicyError::Validation(
                        "tenant_idor.mode must be 'monitor', 'block', or 'off'".to_string(),
                    ));
                }
                cfg.tenant_idor.mode = parsed;
            }
            "protected_tables" => {
                cfg.tenant_idor.protected_tables = parse_protected_tables(val)?;
            }
            other => {
                return Err(PolicyError::Validation(format!(
                    "unknown key '{other}' in [tenant_idor]"
                )));
            }
        }
    }
    cfg.tenant_idor
        .validate()
        .map_err(PolicyError::Validation)?;
    Ok(())
}

fn parse_protected_tables(val: &TomlValue) -> Result<Vec<ProtectedTable>, PolicyError> {
    let arr = as_array(val, "tenant_idor.protected_tables")?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let ctx = format!("tenant_idor.protected_tables[{idx}]");
        match item {
            TomlValue::String(table_name) => {
                let trimmed = table_name.trim();
                if trimmed.is_empty() {
                    return Err(PolicyError::Validation(format!(
                        "{ctx} table name must be non-empty"
                    )));
                }
                out.push(ProtectedTable::new(trimmed, "tenant_id"));
            }
            TomlValue::Table(entry) => {
                let mut table: Option<String> = None;
                let mut tenant_column = "tenant_id".to_string();
                let mut schema: Option<String> = None;
                for (ek, ev) in entry {
                    match ek.as_str() {
                        "table" | "name" => {
                            table = Some(as_str(ev, &format!("{ctx}.{ek}"))?.trim().to_string());
                        }
                        "tenant_column" | "column" => {
                            tenant_column = as_str(ev, &format!("{ctx}.{ek}"))?.trim().to_string();
                        }
                        "schema" => {
                            schema = Some(as_str(ev, &format!("{ctx}.schema"))?.trim().to_string());
                        }
                        other => {
                            return Err(PolicyError::Validation(format!(
                                "unknown key '{other}' in {ctx}"
                            )));
                        }
                    }
                }
                let Some(table_name) = table.filter(|t| !t.is_empty()) else {
                    return Err(PolicyError::Validation(format!(
                        "{ctx}.table is required and must be non-empty"
                    )));
                };
                let pt = ProtectedTable {
                    table: table_name,
                    tenant_column,
                    schema,
                };
                pt.validate().map_err(PolicyError::Validation)?;
                out.push(pt);
            }
            _ => {
                return Err(PolicyError::Validation(format!(
                    "{ctx} must be a table string or inline table {{ table = ..., tenant_column = ... }}"
                )));
            }
        }
    }
    Ok(out)
}
