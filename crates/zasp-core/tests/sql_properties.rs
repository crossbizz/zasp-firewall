//! Deterministic property tests for SQL injection never-block invariants.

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

    fn gen_adversarial_sql_input(&mut self) -> String {
        const FRAGMENTS: &[&str] = &[
            "'",
            "''",
            "\"",
            "`",
            "\\",
            "\\'",
            "$$",
            "$tag$",
            "--",
            "-- ",
            "#",
            "/*",
            "*/",
            "/*!50000",
            ";",
            "(",
            ")",
            ",",
            "=",
            "!=",
            "+",
            "-",
            "*",
            "/",
            "%",
            "%27",
            "%20",
            "$1",
            "?",
            "%s",
            ":id",
            " OR ",
            " AND ",
            " UNION ",
            " SELECT ",
            " FROM ",
            " WHERE ",
            " DROP TABLE ",
            "1=1",
            "a",
            "t",
            "users",
            "O'Brien",
            "L'Oréal",
            " ",
            "\n",
            "\t",
            "0x31",
            "sleep(5)",
            "]",
            "[",
        ];
        let count = 1 + self.next_usize(10);
        let mut out = String::new();
        for _ in 0..count {
            let idx = self.next_usize(FRAGMENTS.len());
            out.push_str(FRAGMENTS[idx]);
        }
        out
    }
}

#[test]
fn property_query_of_placeholders_never_blocks() {
    let engine = Engine::new();
    let queries = [
        ("postgres", "SELECT * FROM t WHERE a = $1 AND b = ?"),
        (
            "postgres",
            "SELECT id, email FROM users WHERE username = $1 AND active = $2",
        ),
        (
            "mysql",
            "INSERT INTO orders (customer_id, total) VALUES (%s, %s)",
        ),
        (
            "sqlite",
            "UPDATE sessions SET expires_at = :exp WHERE token = ? AND user_id = ?",
        ),
    ];

    for (dialect, query) in &queries {
        let boundaries: Vec<usize> = query
            .char_indices()
            .map(|(i, _)| i)
            .chain(std::iter::once(query.len()))
            .collect();
        for i in 0..boundaries.len() {
            for j in (i + 1)..boundaries.len() {
                let sub = &query[boundaries[i]..boundaries[j]];
                let verdict = engine.check(&[sub], SinkKind::Sql, Some(dialect), query);
                assert_eq!(
                    verdict.action,
                    Action::Allow,
                    "placeholder query ({dialect}) blocked on substring {sub:?}"
                );
            }
        }
    }

    let mut rng = Rng(0x5eed_cafe_1234_5678);
    for _ in 0..1_000 {
        let inp = rng.gen_adversarial_sql_input();
        for (dialect, query) in &queries {
            let verdict = engine.check(&[inp.as_str()], SinkKind::Sql, Some(dialect), query);
            assert_eq!(
                verdict.action,
                Action::Allow,
                "placeholder query ({dialect}) blocked on adversarial input {inp:?}"
            );
        }
    }
}

#[test]
fn property_escaped_input_inside_single_string_literal_never_blocks() {
    let engine = Engine::new();
    let mut rng = Rng(0xdead_beef_9876_5432);

    for _ in 0..1_500 {
        let raw = rng.gen_adversarial_sql_input();

        let std_escaped = raw.replace('\'', "''");
        let pg_query = format!("SELECT * FROM items WHERE label = '{std_escaped}'");
        assert_eq!(
            engine
                .check(&[raw.as_str()], SinkKind::Sql, Some("postgres"), &pg_query)
                .action,
            Action::Allow
        );

        let sl_query = format!("SELECT * FROM items WHERE label = '{std_escaped}' AND active = 1");
        assert_eq!(
            engine
                .check(&[raw.as_str()], SinkKind::Sql, Some("sqlite"), &sl_query)
                .action,
            Action::Allow
        );

        let my_escaped = raw.replace('\\', "\\\\").replace('\'', "\\'");
        let my_query = format!("SELECT * FROM items WHERE label = '{my_escaped}'");
        assert_eq!(
            engine
                .check(&[raw.as_str()], SinkKind::Sql, Some("mysql"), &my_query)
                .action,
            Action::Allow
        );

        let pg_e_query = format!("SELECT * FROM items WHERE label = E'{my_escaped}'");
        assert_eq!(
            engine
                .check(
                    &[raw.as_str()],
                    SinkKind::Sql,
                    Some("postgres"),
                    &pg_e_query
                )
                .action,
            Action::Allow
        );
    }
}

#[test]
fn property_empty_inputs_never_block() {
    let engine = Engine::new();
    let queries = [
        "SELECT * FROM users WHERE name = '' OR 1=1 --'",
        "SELECT * FROM users WHERE id = 1; DROP TABLE users; --",
        "SELECT * FROM t UNION SELECT username, password FROM pg_shadow",
    ];
    for query in queries {
        for dialect in ["postgres", "mysql", "sqlite"] {
            assert_eq!(
                engine
                    .check(&[], SinkKind::Sql, Some(dialect), query)
                    .action,
                Action::Allow
            );
        }
    }
}
