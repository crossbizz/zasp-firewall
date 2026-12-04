//! Thin PyO3 JSON bridge for ML classifier score policy evaluation.

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use serde::Deserialize;
use zasp_core::event::{ActorInfo, RequestInfo};
use zasp_core::{Engine, MlScoreRequest, ScanDirection};

#[derive(Debug, Deserialize)]
struct WireMlScoreRequest {
    score: f64,
    #[serde(default)]
    threshold_override: Option<f64>,
    #[serde(default)]
    direction: Option<String>,
    #[serde(default)]
    text: String,
    #[serde(default)]
    sink_package: Option<String>,
    #[serde(default)]
    sink_operation: Option<String>,
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    agent_id: Option<String>,
    #[serde(default)]
    service: Option<String>,
    #[serde(default)]
    request: Option<RequestInfo>,
    #[serde(default)]
    actor: Option<ActorInfo>,
    #[serde(default)]
    event_id: Option<String>,
    #[serde(default)]
    timestamp: Option<String>,
}

pub(crate) fn evaluate_ml_score_json(engine: &Engine, request_json: &str) -> PyResult<String> {
    let wire: WireMlScoreRequest = serde_json::from_str(request_json)
        .map_err(|err| PyValueError::new_err(format!("invalid ML score request JSON: {err}")))?;
    let req = MlScoreRequest {
        score: wire.score,
        threshold_override: wire.threshold_override,
        direction: ScanDirection::parse(wire.direction.as_deref().unwrap_or("input")),
        text: &wire.text,
        sink_package: wire.sink_package.as_deref().unwrap_or("zasp-firewall-ml"),
        sink_operation: wire.sink_operation.as_deref().unwrap_or("classify_prompt"),
        provider: wire.provider.as_deref(),
        model: wire.model.as_deref(),
        agent_id: wire.agent_id.as_deref(),
        service: wire.service.as_deref(),
        request: wire.request,
        actor: wire.actor,
        event_id: wire.event_id.as_deref(),
        timestamp: wire.timestamp.as_deref(),
    };
    let verdict = engine.evaluate_ml_score(&req);
    Ok(serde_json::to_string(&verdict).unwrap_or_else(|_| r#"{"action":"allow"}"#.to_string()))
}
