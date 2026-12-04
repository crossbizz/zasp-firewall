use zasp_core::{
    Action, Config, Engine, ProtectedTable, RuleMode, TenantIdorCheckRequest, TenantIdorConfig,
};

struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
        self.0
    }

    fn ident(&mut self, prefix: &str) -> String {
        let n = self.next() % 100_000;
        format!("{prefix}_{n}")
    }
}

#[test]
fn property_empty_tenant_or_unprotected_table_never_blocks() {
    let cfg = Config {
        tenant_idor: TenantIdorConfig {
            mode: RuleMode::Block,
            protected_tables: vec![ProtectedTable::new("orders", "tenant_id")],
        },
        ..Default::default()
    };
    let engine = Engine::with_config(cfg);
    let mut rng = Lcg(0x86_00_00_01);

    for _ in 0..500 {
        let tbl = rng.ident("public_items");
        let id = rng.next() % 10_000;
        let sql = format!("SELECT * FROM {tbl} WHERE id = {id}");
        let v = engine.check_tenant_idor(&TenantIdorCheckRequest {
            sql: &sql,
            dialect: Some("postgres"),
            tenant_id: Some("tenant_a"),
            params: None,
            named_params: None,
            sink_package: "sql",
            sink_operation: "execute",
            service: None,
            request: None,
            actor: None,
            event_id: None,
            timestamp: None,
        });
        assert_eq!(v.action, Action::Allow);

        // No tenant_id set -> never blocks even on protected table.
        let unscoped_sql = format!("SELECT * FROM orders WHERE id = {id}");
        let v_no_tenant = engine.check_tenant_idor(&TenantIdorCheckRequest {
            sql: &unscoped_sql,
            dialect: Some("postgres"),
            tenant_id: None,
            params: None,
            named_params: None,
            sink_package: "sql",
            sink_operation: "execute",
            service: None,
            request: None,
            actor: None,
            event_id: None,
            timestamp: None,
        });
        assert_eq!(v_no_tenant.action, Action::Allow);
    }
}

#[test]
fn property_properly_scoped_queries_never_false_positive() {
    let cfg = Config {
        tenant_idor: TenantIdorConfig {
            mode: RuleMode::Block,
            protected_tables: vec![
                ProtectedTable::new("orders", "tenant_id"),
                ProtectedTable::new("invoices", "org_id"),
            ],
        },
        ..Default::default()
    };
    let engine = Engine::with_config(cfg);
    let mut rng = Lcg(0x86_00_00_02);

    for _ in 0..500 {
        let tenant = rng.ident("tenant");
        let order_id = rng.next() % 50_000;
        let queries = [
            format!("SELECT id, total FROM orders WHERE id = {order_id} AND tenant_id = '{tenant}'"),
            format!("UPDATE orders SET status = 'ok' WHERE tenant_id = '{tenant}' AND id = {order_id}"),
            format!("DELETE FROM orders WHERE id = {order_id} AND tenant_id = '{tenant}'"),
            format!("INSERT INTO orders (id, tenant_id, total) VALUES ({order_id}, '{tenant}', 99)"),
            format!("SELECT o.id, i.total FROM orders o INNER JOIN invoices i ON o.id = i.order_id WHERE o.tenant_id = '{tenant}' AND i.org_id = '{tenant}'"),
        ];
        for sql in &queries {
            let v = engine.check_tenant_idor(&TenantIdorCheckRequest {
                sql,
                dialect: Some("postgres"),
                tenant_id: Some(&tenant),
                params: None,
                named_params: None,
                sink_package: "sql",
                sink_operation: "execute",
                service: None,
                request: None,
                actor: None,
                event_id: None,
                timestamp: None,
            });
            assert_eq!(v.action, Action::Allow, "unexpected block on: {sql}");
        }
    }
}
