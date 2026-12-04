//! Deterministic property tests for `prototype_pollution` never-block invariants.

use zasp_core::{Action, Engine, SinkKind};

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

    fn gen_safe_key(&mut self) -> &'static str {
        const KEYS: &[&str] = &[
            "name",
            "title",
            "comment",
            "product_stage",
            "__typename",
            "__v",
            "proto",
            "protocol",
            "prototype_id",
            "constructor_name",
            "user_id",
            "meta",
            "tags",
            "filter",
            "page",
            "sort",
        ];
        KEYS[self.next_usize(KEYS.len())]
    }

    fn gen_prose_value(&mut self) -> String {
        const PHRASES: &[&str] = &[
            "We built a quick prototype of the constructor pattern",
            "prototype",
            "constructor",
            "JavaScript prototype chain explanation",
            "Avoid merging __proto__ or constructor.prototype keys",
            "O'Brien & Co",
            "$100 price",
            "v2.0-beta",
            "https://example.com/prototype/v1",
            "normal alphanumeric text 12345",
        ];
        PHRASES[self.next_usize(PHRASES.len())].to_string()
    }
}

#[test]
fn property_safe_json_keys_with_arbitrary_prose_values_never_block() {
    let engine = Engine::new();
    let mut rng = Rng(0x5a50_8202_0001_cafe);

    for _ in 0..2_000 {
        let k1 = rng.gen_safe_key();
        let k2 = rng.gen_safe_key();
        let v1 = rng.gen_prose_value();
        let v2 = rng.gen_prose_value();
        let j1 = serde_json::to_string(&v1).unwrap_or_else(|_| "\"a\"".to_string());
        let j2 = serde_json::to_string(&v2).unwrap_or_else(|_| "\"b\"".to_string());

        let payload = format!(r#"{{"{k1}":{j1},"nested":{{"{k2}":{j2}}}}}"#);
        assert_eq!(
            engine
                .check(
                    &[payload.as_str()],
                    SinkKind::Ingress,
                    Some("json"),
                    &payload
                )
                .action,
            Action::Allow,
            "false positive on benign JSON payload: {payload}"
        );
    }
}

#[test]
fn property_safe_query_strings_with_prototype_words_in_values_never_block() {
    let engine = Engine::new();
    let mut rng = Rng(0x5a50_8202_0002_beef);

    for _ in 0..2_000 {
        let k1 = rng.gen_safe_key();
        let k2 = rng.gen_safe_key();
        let v1 = rng.gen_prose_value().replace('&', "and").replace('=', ":");
        let v2 = rng.gen_prose_value().replace('&', "and").replace('=', ":");
        let query = format!("{k1}={v1}&filter[{k2}]={v2}");
        assert_eq!(
            engine
                .check(&[query.as_str()], SinkKind::Ingress, Some("query"), &query)
                .action,
            Action::Allow,
            "false positive on benign query string: {query}"
        );
    }
}

#[test]
fn property_empty_input_set_never_blocks_prototype_pollution() {
    let engine = Engine::new();
    for (dialect, payload) in [
        ("json", r#"{"__proto__":{"isAdmin":true}}"#),
        ("json", r#"{"constructor":{"prototype":{"admin":true}}}"#),
        ("query", "__proto__[polluted]=1"),
        ("query", "constructor[prototype][isAdmin]=true"),
    ] {
        assert_eq!(
            engine
                .check(&[], SinkKind::Ingress, Some(dialect), payload)
                .action,
            Action::Allow
        );
    }
}
