use pyo3::prelude::*;
use zasp_core::{Action, Engine, SinkKind};

fn parse_sink_kind(sink: &str) -> Option<SinkKind> {
    match sink {
        "sql" => Some(SinkKind::Sql),
        "shell" => Some(SinkKind::Shell),
        "path" => Some(SinkKind::Path),
        "ssrf" => Some(SinkKind::Ssrf),
        _ => None,
    }
}

fn action_to_str(action: Action) -> &'static str {
    match action {
        Action::Allow => "allow",
        Action::Monitor => "monitor",
        Action::Redact => "redact",
        Action::Block => "block",
    }
}

#[pyfunction]
fn core_version() -> &'static str {
    zasp_core::core_version()
}

#[pyfunction]
#[pyo3(signature = (inputs, sink_kind, payload, dialect=None))]
fn check_stub(
    inputs: Vec<String>,
    sink_kind: &str,
    payload: &str,
    dialect: Option<&str>,
) -> (&'static str, Option<String>) {
    let Some(kind) = parse_sink_kind(sink_kind) else {
        return ("allow", None);
    };
    let refs: Vec<&str> = inputs.iter().map(String::as_str).collect();
    let engine = Engine::new();
    let verdict = engine.check(&refs, kind, dialect, payload);
    (action_to_str(verdict.action), verdict.rule_id)
}

#[pymodule]
fn _core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(core_version, m)?)?;
    m.add_function(wrap_pyfunction!(check_stub, m)?)?;
    Ok(())
}
