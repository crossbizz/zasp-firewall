//! Deterministic property tests for `nosql_injection` never-block invariants.

use zasp_core::input::{InputSet, InputSource};
use zasp_core::{Action, CheckRequest, Engine, SinkKind};

struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }

    fn gen_benign_scalar(&mut self) -> String {
        const VALUES: &[&str] = &[
            "alice",
            "user_42",
            "O'Brien",
            "$100 price",
            "$HOME/docs",
            "costs $50-$250 USD",
            "laptop stand",
            "acme-corp",
            "hello@example.com",
            "2026-12-03",
            "order-99812",
            "Use $gt or $ne in MongoDB queries",
            "100% organic $5 coffee",
            "v2.4.1-beta",
        ];
        let a = VALUES[self.next_usize(VALUES.len())];
        let b = VALUES[self.next_usize(VALUES.len())];
        if self.next_usize(2) == 0 {
            a.to_string()
        } else {
            format!("{a} {b}")
        }
    }
}

#[test]
fn property_plain_scalar_inputs_in_static_mongodb_queries_never_block() {
    let engine = Engine::new();
    let mut rng = Rng(0x5a50_8101_0001_beef);

    for _ in 0..2_000 {
        let scalar = rng.gen_benign_scalar();
        let encoded = serde_json::to_string(&scalar).unwrap_or_else(|_| "\"fallback\"".to_string());

        let queries = [
            format!(r#"{{"status":{{"$in":["open","pending"]}},"owner":{encoded}}}"#),
            format!(
                r#"{{"$and":[{{"title":{encoded}}},{{"deleted":{{"$ne":true}}}},{{"price":{{"$gte":10}}}}]}}"#
            ),
            format!(r#"{{"title":{{"$regex":{encoded},"$options":"i"}},"stock":{{"$gt":0}}}}"#),
            format!(
                r#"[{{"$match":{{"category":{encoded},"active":true}}}},{{"$lookup":{{"from":"vendors","localField":"vid","foreignField":"_id","as":"v"}}}},{{"$limit":25}}]"#
            ),
            format!(r#"{{"$set":{{"bio":{encoded}}},"$inc":{{"version":1}}}}"#),
        ];

        let mut inputs = InputSet::new();
        inputs.add(InputSource::Body, "queryValue", scalar.as_str());

        for payload in &queries {
            let req = CheckRequest {
                inputs: &inputs,
                sink_kind: SinkKind::Nosql,
                sink_package: "mongodb",
                sink_operation: "collection.find",
                dialect: Some("mongodb"),
                payload,
                argv: None,
                resolved_ips: None,
                service: None,
                request: None,
                actor: None,
                event_id: None,
                timestamp: None,
            };
            assert_eq!(
                engine.check_request(&req).action,
                Action::Allow,
                "false positive on benign scalar {scalar:?} in static query {payload}"
            );
        }
    }
}

#[test]
fn property_empty_input_set_never_blocks_any_nosql_query() {
    let engine = Engine::new();
    let dangerous_static_queries = [
        r#"{"$where":"this.a > this.b"}"#,
        r#"{"username":"admin","password":{"$ne":""}}"#,
        r#"{"$expr":{"$function":{"body":"function(){return true;}","args":[],"lang":"js"}}}"#,
        r#"[{"$match":{"x":{"$gt":0}}},{"$lookup":{"from":"secrets","localField":"a","foreignField":"b","as":"s"}},{"$out":"dump"}]"#,
        r#"{"$or":[{"role":"admin"},{"$regex":".*"}]}"#,
    ];

    for payload in dangerous_static_queries {
        assert_eq!(
            engine
                .check(&[], SinkKind::Nosql, Some("mongodb"), payload)
                .action,
            Action::Allow,
            "empty InputSet must never block: {payload}"
        );
    }
}
