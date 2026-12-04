use wasm_bindgen::prelude::*;
use zasp_core::{Engine, SinkKind, Verdict};

fn parse_sink_kind(sink: &str) -> Option<SinkKind> {
    match sink {
        "sql" => Some(SinkKind::Sql),
        "shell" => Some(SinkKind::Shell),
        "path" => Some(SinkKind::Path),
        "ssrf" => Some(SinkKind::Ssrf),
        _ => None,
    }
}

#[wasm_bindgen]
pub fn core_version() -> String {
    zasp_core::core_version().to_string()
}

/// Evaluate a sink payload and return JSON-encoded `Verdict`.
#[wasm_bindgen]
pub fn check_stub_json(
    inputs_json: &str,
    sink_kind: &str,
    dialect: Option<String>,
    payload: &str,
) -> String {
    let inputs: Vec<String> = serde_json::from_str(inputs_json).unwrap_or_default();
    let verdict = match parse_sink_kind(sink_kind) {
        Some(kind) => {
            let refs: Vec<&str> = inputs.iter().map(String::as_str).collect();
            let engine = Engine::new();
            engine.check(&refs, kind, dialect.as_deref(), payload)
        }
        None => Verdict::allow(),
    };
    serde_json::to_string(&verdict).unwrap_or_else(|_| r#"{"action":"allow"}"#.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasm_binding_returns_valid_verdict_json() {
        assert_eq!(core_version(), zasp_core::core_version());
        let json = check_stub_json(
            r#"["' OR 1=1"]"#,
            "sql",
            Some("postgres".to_string()),
            "SELECT * FROM users",
        );
        assert!(json.contains(r#""action":"allow""#));
    }
}
