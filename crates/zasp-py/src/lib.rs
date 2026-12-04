//! Thin PyO3 bindings for `zasp-core` (type conversion only; zero detection logic).

mod ingress;
mod mcp;
mod ml;
mod tenant_idor;

use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use std::panic::{catch_unwind, AssertUnwindSafe};
use zasp_core::event::{ActorInfo, RequestInfo};
use zasp_core::{
    Action, CheckRequest, Config, Engine, InputSet, InputSource, ScanDirection, ScanTextRequest,
    SinkKind, StreamChunkResult, StreamScanner, Verdict,
};

fn action_to_str(action: Action) -> &'static str {
    match action {
        Action::Allow => "allow",
        Action::Monitor => "monitor",
        Action::Redact => "redact",
        Action::Block => "block",
    }
}

fn verdict_to_json(verdict: &Verdict) -> String {
    serde_json::to_string(verdict).unwrap_or_else(|_| r#"{"action":"allow"}"#.to_string())
}

fn stream_result_to_json(res: &StreamChunkResult) -> String {
    serde_json::to_string(res)
        .unwrap_or_else(|_| r#"{"output":"","action":"allow","redacted":false}"#.to_string())
}

/// Stateful Rust streaming guardrail scanner exposed to Python.
#[pyclass(name = "StreamScanner")]
struct PyStreamScanner {
    inner: StreamScanner,
}

#[pymethods]
impl PyStreamScanner {
    fn push_chunk(&mut self, chunk: &str) -> PyResult<String> {
        run_guarded(|| Ok(stream_result_to_json(&self.inner.push_chunk(chunk))))
    }

    fn finish(&mut self) -> PyResult<String> {
        run_guarded(|| Ok(stream_result_to_json(&self.inner.finish())))
    }

    fn is_blocked(&self) -> PyResult<bool> {
        run_guarded(|| Ok(self.inner.is_blocked()))
    }

    fn detected_rules(&self) -> PyResult<Vec<String>> {
        run_guarded(|| Ok(self.inner.detected_rules().to_vec()))
    }
}

fn run_guarded<T, F>(f: F) -> PyResult<T>
where
    F: FnOnce() -> PyResult<T>,
{
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(res) => res,
        Err(_) => Err(PyRuntimeError::new_err("internal zasp-core panic caught")),
    }
}

/// Stateful Rust detection engine exposed to Python.
#[pyclass(name = "Engine")]
struct PyEngine {
    inner: Engine,
}

#[pymethods]
impl PyEngine {
    #[new]
    #[pyo3(signature = (config_json=None))]
    fn new(config_json: Option<&str>) -> PyResult<Self> {
        run_guarded(|| {
            let inner = match config_json {
                Some(raw) if !raw.trim().is_empty() => {
                    let cfg = Config::from_json(raw)
                        .map_err(|err| PyValueError::new_err(err.to_string()))?;
                    Engine::with_config(cfg)
                }
                _ => Engine::new(),
            };
            Ok(Self { inner })
        })
    }

    fn swap_config_json(&self, config_json: &str) -> PyResult<u64> {
        run_guarded(|| {
            self.inner
                .swap_config_json(config_json)
                .map_err(|err| PyValueError::new_err(err.to_string()))
        })
    }

    #[pyo3(signature = (toml_str, fallback_mode=None))]
    fn apply_policy_toml(&self, toml_str: &str, fallback_mode: Option<&str>) -> PyResult<u64> {
        run_guarded(|| {
            let fallback = match fallback_mode {
                Some(raw) if !raw.trim().is_empty() => {
                    let parsed = zasp_core::RuleMode::parse(raw)
                        .ok_or_else(|| PyValueError::new_err(format!("invalid mode '{raw}'")))?;
                    Some(parsed)
                }
                _ => None,
            };
            self.inner
                .apply_policy_toml_with_fallback(toml_str, fallback)
                .map_err(|err| PyValueError::new_err(err.to_string()))
        })
    }

    fn apply_remote_config_json(&self, raw_json: &str) -> PyResult<u64> {
        run_guarded(|| {
            self.inner
                .apply_remote_config_json(raw_json)
                .map_err(|err| PyValueError::new_err(err.to_string()))
        })
    }

    fn config_json(&self) -> PyResult<String> {
        run_guarded(|| Ok(self.inner.config_json()))
    }

    fn config_version(&self) -> PyResult<u64> {
        run_guarded(|| Ok(self.inner.config().version))
    }

    #[pyo3(signature = (inputs, sink_kind, payload, dialect=None, argv=None, resolved_ips=None))]
    fn check_raw(
        &self,
        inputs: Vec<String>,
        sink_kind: &str,
        payload: &str,
        dialect: Option<&str>,
        argv: Option<Vec<String>>,
        resolved_ips: Option<Vec<String>>,
    ) -> PyResult<(String, Option<String>, Option<String>)> {
        run_guarded(|| {
            let Some(kind) = SinkKind::parse(sink_kind) else {
                return Ok(("allow".to_string(), None, None));
            };
            let refs: Vec<&str> = inputs.iter().map(String::as_str).collect();
            let verdict = if kind == SinkKind::Shell {
                if let Some(args) = &argv {
                    self.inner.check_shell_argv(&refs, args, payload)
                } else {
                    self.inner.check(&refs, kind, dialect, payload)
                }
            } else if kind == SinkKind::Ssrf {
                let ips = resolved_ips.unwrap_or_default();
                self.inner.check_ssrf(&refs, dialect, payload, &ips)
            } else {
                self.inner.check(&refs, kind, dialect, payload)
            };
            Ok((
                action_to_str(verdict.action).to_string(),
                verdict.rule_id,
                verdict.redacted_text,
            ))
        })
    }

    #[pyo3(signature = (inputs, sink_kind, payload, dialect=None))]
    fn quick_needs_full_check(
        &self,
        inputs: &Bound<'_, PyAny>,
        sink_kind: &str,
        payload: &str,
        dialect: Option<&str>,
    ) -> PyResult<bool> {
        run_guarded(|| {
            let Some(kind) = SinkKind::parse(sink_kind) else {
                return Ok(false);
            };
            if payload.is_empty() {
                return Ok(false);
            }
            let mut input_set = InputSet::new();
            if let Ok(list) = inputs.downcast::<pyo3::types::PyList>() {
                if list.is_empty() {
                    return Ok(false);
                }
                for item in list.iter() {
                    if let Ok(tup) = item.downcast::<pyo3::types::PyTuple>() {
                        if tup.len() >= 3 {
                            if let Ok(val_any) = tup.get_item(2) {
                                if let Ok(py_str) = val_any.downcast::<pyo3::types::PyString>() {
                                    if let Ok(s) = py_str.to_str() {
                                        input_set.add(InputSource::Unknown, "", s);
                                    } else if let Ok(cow) = py_str.to_cow() {
                                        input_set.add(InputSource::Unknown, "", cow.as_ref());
                                    }
                                } else if let Ok(val) = val_any.extract::<String>() {
                                    input_set.add(InputSource::Unknown, "", val);
                                }
                            }
                            continue;
                        }
                    }
                    if let Ok((_src, _path, val)) = item.extract::<(String, String, String)>() {
                        input_set.add(InputSource::Unknown, "", val);
                    }
                }
            } else {
                let extracted: Vec<(String, String, String)> = inputs.extract()?;
                if extracted.is_empty() {
                    return Ok(false);
                }
                for (_source, _path, value) in extracted {
                    input_set.add(InputSource::Unknown, "", value);
                }
            }
            if input_set.is_empty() {
                return Ok(false);
            }
            Ok(self
                .inner
                .has_classic_detection(&input_set, kind, dialect, payload))
        })
    }

    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        inputs,
        sink_kind,
        sink_package,
        sink_operation,
        payload,
        dialect=None,
        service=None,
        request_json=None,
        actor_json=None,
        event_id=None,
        timestamp=None,
        argv=None,
        resolved_ips=None
    ))]
    fn check_sink_json(
        &self,
        inputs: Vec<(String, String, String)>,
        sink_kind: &str,
        sink_package: &str,
        sink_operation: &str,
        payload: &str,
        dialect: Option<&str>,
        service: Option<&str>,
        request_json: Option<&str>,
        actor_json: Option<&str>,
        event_id: Option<&str>,
        timestamp: Option<&str>,
        argv: Option<Vec<String>>,
        resolved_ips: Option<Vec<String>>,
    ) -> PyResult<String> {
        run_guarded(|| {
            let Some(kind) = SinkKind::parse(sink_kind) else {
                return Ok(verdict_to_json(&Verdict::allow()));
            };
            let mut input_set = InputSet::new();
            for (source, path, value) in inputs {
                input_set.add(InputSource::parse_lossy(&source), path, value);
            }
            let request: Option<RequestInfo> = request_json
                .filter(|s| !s.is_empty())
                .and_then(|s| serde_json::from_str(s).ok());
            let actor: Option<ActorInfo> = actor_json
                .filter(|s| !s.is_empty())
                .and_then(|s| serde_json::from_str(s).ok());

            let req = CheckRequest {
                inputs: &input_set,
                sink_kind: kind,
                sink_package,
                sink_operation,
                dialect,
                payload,
                argv: argv.as_deref(),
                resolved_ips: resolved_ips.as_deref(),
                service,
                request,
                actor,
                event_id,
                timestamp,
            };
            let verdict = self.inner.check_request(&req);
            Ok(verdict_to_json(&verdict))
        })
    }

    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (
        direction,
        text,
        sink_package="llm",
        sink_operation="scan_text",
        provider=None,
        model=None,
        agent_id=None,
        service=None,
        request_json=None,
        actor_json=None,
        event_id=None,
        timestamp=None
    ))]
    fn scan_text_json(
        &self,
        direction: &str,
        text: &str,
        sink_package: &str,
        sink_operation: &str,
        provider: Option<&str>,
        model: Option<&str>,
        agent_id: Option<&str>,
        service: Option<&str>,
        request_json: Option<&str>,
        actor_json: Option<&str>,
        event_id: Option<&str>,
        timestamp: Option<&str>,
    ) -> PyResult<String> {
        run_guarded(|| {
            let request: Option<RequestInfo> = request_json
                .filter(|s| !s.is_empty())
                .and_then(|s| serde_json::from_str(s).ok());
            let actor: Option<ActorInfo> = actor_json
                .filter(|s| !s.is_empty())
                .and_then(|s| serde_json::from_str(s).ok());
            let req = ScanTextRequest {
                direction: ScanDirection::parse(direction),
                text,
                sink_package,
                sink_operation,
                provider,
                model,
                agent_id,
                service,
                request,
                actor,
                event_id,
                timestamp,
            };
            let verdict = self.inner.scan_text(&req);
            Ok(verdict_to_json(&verdict))
        })
    }

    #[pyo3(signature = (direction="output"))]
    fn new_stream_scanner(&self, direction: &str) -> PyResult<PyStreamScanner> {
        run_guarded(|| {
            Ok(PyStreamScanner {
                inner: self
                    .inner
                    .new_stream_scanner(ScanDirection::parse(direction)),
            })
        })
    }

    fn authorize_mcp_tool_json(&self, request_json: &str) -> PyResult<String> {
        run_guarded(|| mcp::authorize_mcp_tool_json(&self.inner, request_json))
    }

    fn evaluate_mcp_tool_list_json(&self, request_json: &str) -> PyResult<String> {
        run_guarded(|| mcp::evaluate_mcp_tool_list_json(&self.inner, request_json))
    }

    fn evaluate_ml_score_json(&self, request_json: &str) -> PyResult<String> {
        run_guarded(|| ml::evaluate_ml_score_json(&self.inner, request_json))
    }

    fn has_ingress_rules(&self) -> PyResult<bool> {
        run_guarded(|| Ok(self.inner.has_ingress_rules()))
    }

    fn check_ingress_json(&self, request_json: &str) -> PyResult<String> {
        run_guarded(|| ingress::check_ingress_json(&self.inner, request_json))
    }

    fn has_rate_limits(&self) -> PyResult<bool> {
        run_guarded(|| Ok(self.inner.has_rate_limits()))
    }

    fn check_rate_limit_json(&self, request_json: &str) -> PyResult<String> {
        run_guarded(|| ingress::check_rate_limit_json(&self.inner, request_json))
    }

    fn record_attack_wave_hit_json(&self, request_json: &str) -> PyResult<String> {
        run_guarded(|| ingress::record_attack_wave_hit_json(&self.inner, request_json))
    }

    fn has_tenant_idor_rules(&self) -> PyResult<bool> {
        run_guarded(|| Ok(self.inner.has_tenant_idor_rules()))
    }

    fn unparseable_sql_count(&self) -> PyResult<u64> {
        run_guarded(|| Ok(self.inner.unparseable_sql_count()))
    }

    fn check_tenant_idor_json(&self, request_json: &str) -> PyResult<String> {
        run_guarded(|| tenant_idor::check_tenant_idor_json(&self.inner, request_json))
    }

    fn drain_event_batch_json(&self, instance_id: &str, max_events: usize) -> PyResult<String> {
        run_guarded(|| {
            let batch = self.inner.drain_event_batch(instance_id, max_events);
            Ok(serde_json::to_string(&batch).unwrap_or_else(|_| {
                r#"{"schema":"zasp.firewall.events/v1","instance_id":"","events":[]}"#.to_string()
            }))
        })
    }

    fn buffered_events(&self) -> PyResult<usize> {
        run_guarded(|| Ok(self.inner.buffered_events()))
    }

    fn dropped_events(&self) -> PyResult<u64> {
        run_guarded(|| Ok(self.inner.dropped_events()))
    }
}

#[pyfunction]
fn core_version() -> &'static str {
    zasp_core::core_version()
}

#[pyfunction]
fn validate_policy_toml(toml_str: &str) -> PyResult<String> {
    run_guarded(|| {
        zasp_core::validate_policy_toml(toml_str)
            .map_err(|err| PyValueError::new_err(err.to_string()))
    })
}

#[pyfunction]
fn validate_remote_config_json(raw_json: &str) -> PyResult<String> {
    run_guarded(|| {
        zasp_core::validate_remote_config_json(raw_json)
            .map_err(|err| PyValueError::new_err(err.to_string()))
    })
}

#[pyfunction]
#[pyo3(signature = (inputs, sink_kind, payload, dialect=None))]
fn check_stub(
    inputs: Vec<String>,
    sink_kind: &str,
    payload: &str,
    dialect: Option<&str>,
) -> PyResult<(&'static str, Option<String>)> {
    run_guarded(|| {
        let Some(kind) = SinkKind::parse(sink_kind) else {
            return Ok(("allow", None));
        };
        let refs: Vec<&str> = inputs.iter().map(String::as_str).collect();
        let engine = Engine::new();
        let verdict = engine.check(&refs, kind, dialect, payload);
        Ok((action_to_str(verdict.action), verdict.rule_id))
    })
}

#[pymodule]
fn _core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyEngine>()?;
    m.add_class::<PyStreamScanner>()?;
    m.add_function(wrap_pyfunction!(core_version, m)?)?;
    m.add_function(wrap_pyfunction!(validate_policy_toml, m)?)?;
    m.add_function(wrap_pyfunction!(validate_remote_config_json, m)?)?;
    m.add_function(wrap_pyfunction!(check_stub, m)?)?;
    Ok(())
}
