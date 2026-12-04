//! SQL AST-based Tenant IDOR detector (monitor first by default; unparseable SQL allowed & counted).
//!
//! No I/O, no threads, no OS clock calls, no `unwrap`/`expect`/`panic!`/`unsafe`.

mod analyzer;
mod dml;
mod normalize;
mod predicates;

use crate::config::{Config, RuleMode};
use crate::detectors::tenant_idor::analyzer::statement_has_tenant_idor;
use crate::detectors::tenant_idor::normalize::parse_statements;
use crate::detectors::tenant_idor::predicates::ParamBindings;
use crate::engine::Engine;
use crate::event::{ActorInfo, Event, EventCategory, RequestInfo, Severity, SinkInfo};
use crate::verdict::{Action, Verdict};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

/// Rule identifier emitted on Tenant IDOR detections.
pub const RULE_TENANT_IDOR: &str = "tenant_idor";

fn default_tenant_column() -> String {
    "tenant_id".to_string()
}

fn default_tenant_idor_mode() -> RuleMode {
    // Monitor first by default per implementation plan Task 8.6.
    RuleMode::Monitor
}

/// One protected multi-tenant SQL table and its tenant-isolation column.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedTable {
    pub table: String,
    #[serde(default = "default_tenant_column")]
    pub tenant_column: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
}

impl ProtectedTable {
    pub fn new(table: impl Into<String>, tenant_column: impl Into<String>) -> Self {
        Self {
            table: table.into(),
            tenant_column: tenant_column.into(),
            schema: None,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.table.trim().is_empty() {
            return Err("tenant_idor.protected_tables[].table must be non-empty".to_string());
        }
        if self.tenant_column.trim().is_empty() {
            return Err(
                "tenant_idor.protected_tables[].tenant_column must be non-empty".to_string(),
            );
        }
        if let Some(schema) = &self.schema {
            if schema.trim().is_empty() {
                return Err("tenant_idor.protected_tables[].schema must be non-empty".to_string());
            }
        }
        Ok(())
    }
}

/// Configuration for SQL AST-based Tenant IDOR detection (`[tenant_idor]` in `zasp-firewall.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantIdorConfig {
    #[serde(default = "default_tenant_idor_mode")]
    pub mode: RuleMode,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protected_tables: Vec<ProtectedTable>,
}

impl Default for TenantIdorConfig {
    fn default() -> Self {
        Self {
            mode: default_tenant_idor_mode(),
            protected_tables: Vec::new(),
        }
    }
}

impl TenantIdorConfig {
    pub fn validate(&self) -> Result<(), String> {
        if matches!(self.mode, RuleMode::Redact) {
            return Err("tenant_idor.mode must be 'monitor', 'block', or 'off'".to_string());
        }
        for pt in &self.protected_tables {
            pt.validate()?;
        }
        Ok(())
    }

    /// Returns `true` only when at least one protected table is configured and rule is not off.
    pub fn is_active(&self, cfg: &Config) -> bool {
        if self.protected_tables.is_empty() || cfg.is_kill_switched() {
            return false;
        }
        if self.mode != RuleMode::Off {
            return true;
        }
        if let Some(rp) = cfg.rules.get(RULE_TENANT_IDOR) {
            if rp.mode != RuleMode::Off {
                return true;
            }
        }
        cfg.overrides.iter().any(|ov| {
            ov.match_criteria.rule_id.as_deref() == Some(RULE_TENANT_IDOR)
                && ov.mode != RuleMode::Off
        })
    }
}

/// Request context passed to `Engine::check_tenant_idor`.
#[derive(Debug, Clone)]
pub struct TenantIdorCheckRequest<'a> {
    pub sql: &'a str,
    pub dialect: Option<&'a str>,
    pub tenant_id: Option<&'a str>,
    pub params: Option<&'a [String]>,
    pub named_params: Option<&'a BTreeMap<String, String>>,
    pub sink_package: &'a str,
    pub sink_operation: &'a str,
    pub service: Option<&'a str>,
    pub request: Option<RequestInfo>,
    pub actor: Option<ActorInfo>,
    pub event_id: Option<&'a str>,
    pub timestamp: Option<&'a str>,
}

impl Engine {
    /// Fast-path helper: returns `true` only when `protected_tables` is configured and active.
    pub fn has_tenant_idor_rules(&self) -> bool {
        let cfg = self.config();
        cfg.tenant_idor.is_active(&cfg)
    }

    /// Number of SQL queries touching a protected table that could not be parsed and failed open.
    pub fn unparseable_sql_count(&self) -> u64 {
        self.unparseable_sql_counter().load(Ordering::Relaxed)
    }

    /// Evaluate a SQL query for Tenant IDOR violations against configured `protected_tables`.
    ///
    /// Fast path skips parsing when `protected_tables` is empty, `tenant_id` is unset, or no
    /// protected table name appears in `sql`. Unparseable SQL is ALWAYS allowed and counted.
    pub fn check_tenant_idor(&self, req: &TenantIdorCheckRequest<'_>) -> Verdict {
        let cfg = self.config();
        if cfg.is_kill_switched() || cfg.tenant_idor.protected_tables.is_empty() {
            return Verdict::allow();
        }
        let Some(active_tenant) = req.tenant_id.map(str::trim).filter(|t| !t.is_empty()) else {
            return Verdict::allow();
        };
        if req.sql.trim().is_empty() {
            return Verdict::allow();
        }

        let route = req.request.as_ref().and_then(|r| r.route.as_deref());
        let method = req.request.as_ref().and_then(|r| r.method.as_deref());
        let role = req.actor.as_ref().and_then(|a| a.role.as_deref());
        let mode =
            resolve_tenant_idor_mode(&cfg, route, method, req.service, role, req.sink_package);
        if mode == RuleMode::Off {
            return Verdict::allow();
        }

        // Fast substring pre-check: avoid invoking the SQL parser if no protected table is named.
        if !contains_any_protected_table(req.sql, &cfg.tenant_idor.protected_tables) {
            return Verdict::allow();
        }

        let Some(statements) = parse_statements(req.sql, req.dialect) else {
            self.unparseable_sql_counter()
                .fetch_add(1, Ordering::Relaxed);
            return Verdict::allow();
        };

        let bindings = ParamBindings {
            positional: req.params,
            named: req.named_params,
        };
        let violated = statements.iter().any(|stmt| {
            statement_has_tenant_idor(
                stmt,
                &cfg.tenant_idor.protected_tables,
                active_tenant,
                bindings,
            )
        });
        if !violated {
            return Verdict::allow();
        }

        let action = match mode {
            RuleMode::Block | RuleMode::Redact => Action::Block,
            RuleMode::Monitor => Action::Monitor,
            RuleMode::Off => return Verdict::allow(),
        };

        let event_id = match req.event_id {
            Some(id) if !id.is_empty() => id.to_string(),
            _ => self.next_event_id(),
        };
        let at = req
            .timestamp
            .filter(|s| !s.is_empty())
            .unwrap_or("1970-01-01T00:00:00Z")
            .to_string();
        let sink = SinkInfo::new("sql", req.sink_package, req.sink_operation, req.dialect);
        let event = Event::from_detection(
            event_id,
            at.clone(),
            RULE_TENANT_IDOR.to_string(),
            EventCategory::Injection,
            Severity::High,
            action,
            cfg.version,
            sink,
            None,
            req.sql,
            cfg.reporting.mode,
            req.request.clone(),
            req.actor.clone(),
        );
        self.record_event(event);
        self.correlate_attack_detection(
            &cfg,
            RULE_TENANT_IDOR,
            req.sink_package,
            req.service,
            req.request.as_ref(),
            None,
            req.actor.as_ref(),
            &at,
        );

        Verdict {
            action,
            rule_id: Some(RULE_TENANT_IDOR.to_string()),
            input_source: None,
            redacted_text: None,
        }
    }
}

fn resolve_tenant_idor_mode(
    cfg: &Config,
    route: Option<&str>,
    method: Option<&str>,
    service: Option<&str>,
    role: Option<&str>,
    sink_package: &str,
) -> RuleMode {
    if cfg.is_kill_switched() {
        return RuleMode::Off;
    }
    let mut override_mode: Option<RuleMode> = None;
    for ov in &cfg.overrides {
        if ov.match_criteria.matches_with_method(
            RULE_TENANT_IDOR,
            route,
            method,
            service,
            role,
            Some(sink_package),
        ) {
            override_mode = Some(ov.mode);
        }
    }
    if let Some(m) = override_mode {
        return m;
    }
    if let Some(rule_policy) = cfg.rules.get(RULE_TENANT_IDOR) {
        return rule_policy.mode;
    }
    // Never inherit `cfg.default_mode`: stays `monitor` first unless explicitly opted into `block`.
    cfg.tenant_idor.mode
}

fn contains_any_protected_table(sql: &str, tables: &[ProtectedTable]) -> bool {
    let hay = sql.as_bytes();
    tables
        .iter()
        .any(|pt| contains_ascii_ci(hay, pt.table.as_bytes()))
}

fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}
