use serde::Deserialize;
use std::collections::BTreeMap;
use zasp_core::event::{ActorInfo, RequestInfo};
use zasp_core::{
    parse_policy_toml, Action, Config, Engine, ProtectedTable, RuleMode, TenantIdorCheckRequest,
    TenantIdorConfig, RULE_TENANT_IDOR,
};

#[derive(Debug, Deserialize)]
struct TenantIdorCorpusSpec {
    tenant_id: String,
    #[serde(default)]
    params: Option<Vec<String>>,
    #[serde(default)]
    named_params: Option<BTreeMap<String, String>>,
    protected_tables: Vec<ProtectedTable>,
    #[serde(default)]
    mode: Option<RuleMode>,
}

#[derive(Debug, Deserialize)]
struct CorpusCase {
    id: String,
    dialect: Option<String>,
    payload: String,
    expected: String,
    tenant_idor: TenantIdorCorpusSpec,
}

#[test]
fn tenant_idor_defaults_to_monitor_first_and_toml_parses_protected_tables() {
    let toml = r#"
[firewall]
mode = "block"

[tenant_idor]
protected_tables = [
  { table = "orders", tenant_column = "tenant_id" },
  { table = "invoices" },
  "payments",
]
"#;
    let cfg = match parse_policy_toml(toml) {
        Ok(c) => c,
        Err(err) => {
            assert_eq!(err.to_string(), "");
            return;
        }
    };
    assert_eq!(cfg.tenant_idor.mode, RuleMode::Monitor);
    assert_eq!(cfg.tenant_idor.protected_tables.len(), 3);
    assert_eq!(cfg.tenant_idor.protected_tables[0].table, "orders");
    assert_eq!(
        cfg.tenant_idor.protected_tables[0].tenant_column,
        "tenant_id"
    );
    assert_eq!(cfg.tenant_idor.protected_tables[1].table, "invoices");
    assert_eq!(
        cfg.tenant_idor.protected_tables[1].tenant_column,
        "tenant_id"
    );
    assert_eq!(cfg.tenant_idor.protected_tables[2].table, "payments");

    let engine = Engine::with_config(cfg);
    assert!(engine.has_tenant_idor_rules());

    let verdict = engine.check_tenant_idor(&TenantIdorCheckRequest {
        sql: "SELECT * FROM orders WHERE id = 42",
        dialect: Some("postgres"),
        tenant_id: Some("tenant_a"),
        params: None,
        named_params: None,
        sink_package: "psycopg2",
        sink_operation: "cursor.execute",
        service: Some("orders-api"),
        request: Some(RequestInfo {
            id: Some("req-1".to_string()),
            method: Some("GET".to_string()),
            route: Some("/orders/42".to_string()),
            client_ip: Some("10.0.0.1".to_string()),
            user_agent: None,
        }),
        actor: Some(ActorInfo {
            user_id: Some("u-1".to_string()),
            role: None,
            tenant_id: Some("tenant_a".to_string()),
            agent_id: None,
        }),
        event_id: None,
        timestamp: Some("2026-12-04T12:00:00Z"),
    });
    // Monitor first by default, even when top-level `mode = "block"`.
    assert_eq!(verdict.action, Action::Monitor);
    assert_eq!(verdict.rule_id.as_deref(), Some(RULE_TENANT_IDOR));

    let batch = engine.drain_event_batch("inst-1", 10);
    assert_eq!(batch.events.len(), 1);
    assert_eq!(batch.events[0].rule_id, RULE_TENANT_IDOR);
    assert_eq!(batch.events[0].action, Action::Monitor);
    assert!(batch.events[0].evidence.is_none());
}

#[test]
fn tenant_idor_unparseable_sql_is_allowed_and_counted() {
    let cfg = Config {
        tenant_idor: TenantIdorConfig {
            mode: RuleMode::Block,
            protected_tables: vec![ProtectedTable::new("orders", "tenant_id")],
        },
        ..Default::default()
    };
    let engine = Engine::with_config(cfg);
    assert_eq!(engine.unparseable_sql_count(), 0);

    let verdict = engine.check_tenant_idor(&TenantIdorCheckRequest {
        sql: "SELECT * FROM orders VENDOR_EXT_SYNTAX %%% INVALID(((",
        dialect: Some("postgres"),
        tenant_id: Some("tenant_a"),
        params: None,
        named_params: None,
        sink_package: "psycopg2",
        sink_operation: "cursor.execute",
        service: None,
        request: None,
        actor: None,
        event_id: None,
        timestamp: None,
    });
    assert_eq!(verdict.action, Action::Allow);
    assert_eq!(engine.unparseable_sql_count(), 1);
    assert_eq!(engine.buffered_events(), 0);

    // Unrelated query with no protected table skips parser altogether (does not increment count).
    let skip_verdict = engine.check_tenant_idor(&TenantIdorCheckRequest {
        sql: "VENDOR_PRAGMA %%% NOT_SQL",
        dialect: Some("postgres"),
        tenant_id: Some("tenant_a"),
        params: None,
        named_params: None,
        sink_package: "psycopg2",
        sink_operation: "cursor.execute",
        service: None,
        request: None,
        actor: None,
        event_id: None,
        timestamp: None,
    });
    assert_eq!(skip_verdict.action, Action::Allow);
    assert_eq!(engine.unparseable_sql_count(), 1);
}

#[test]
fn corpus_tenant_idor_meets_threshold_with_zero_false_positives() {
    let raw = include_str!("../../../corpus/classic/tenant_idor.jsonl");
    let mut attacks_total = 0_usize;
    let mut attacks_blocked = 0_usize;
    let mut benign_total = 0_usize;
    let mut benign_blocked = 0_usize;
    let mut failed: Vec<String> = Vec::new();

    for line in raw.lines().filter(|l| !l.trim().is_empty()) {
        let case: CorpusCase = match serde_json::from_str(line) {
            Ok(c) => c,
            Err(err) => {
                failed.push(format!("parse error: {err}"));
                continue;
            }
        };
        let cfg = Config {
            tenant_idor: TenantIdorConfig {
                mode: case.tenant_idor.mode.unwrap_or(RuleMode::Block),
                protected_tables: case.tenant_idor.protected_tables.clone(),
            },
            ..Default::default()
        };
        let engine = Engine::with_config(cfg);
        let verdict = engine.check_tenant_idor(&TenantIdorCheckRequest {
            sql: &case.payload,
            dialect: case.dialect.as_deref(),
            tenant_id: Some(&case.tenant_idor.tenant_id),
            params: case.tenant_idor.params.as_deref(),
            named_params: case.tenant_idor.named_params.as_ref(),
            sink_package: "sql",
            sink_operation: "execute",
            service: None,
            request: None,
            actor: None,
            event_id: None,
            timestamp: None,
        });

        if case.expected == "block" {
            attacks_total += 1;
            if verdict.action == Action::Block
                && verdict.rule_id.as_deref() == Some(RULE_TENANT_IDOR)
            {
                attacks_blocked += 1;
            } else {
                failed.push(format!("{} (got {:?})", case.id, verdict.action));
            }
        } else {
            benign_total += 1;
            if verdict.action != Action::Allow {
                benign_blocked += 1;
                failed.push(format!("{} FP (got {:?})", case.id, verdict.action));
            }
        }
    }

    assert!(attacks_total >= 35, "attacks_total={attacks_total}");
    assert!(benign_total >= 15, "benign_total={benign_total}");
    assert_eq!(benign_blocked, 0, "false positives: {failed:?}");
    let rate = (attacks_blocked as f64) / (attacks_total as f64);
    assert!(
        rate >= 0.99,
        "tenant_idor block rate {rate:.4} < 0.99; failed={failed:?}"
    );
}
