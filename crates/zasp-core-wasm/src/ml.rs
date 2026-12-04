//! WebAssembly ABI export for ML classifier score policy evaluation.
//!
//! Type conversion only; zero detection logic lives here.

use crate::{engines, read_utf8, set_result};
use serde::Deserialize;
use zasp_core::event::{ActorInfo, RequestInfo};
use zasp_core::{MlScoreRequest, ScanDirection};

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

/// Evaluate an ML classifier score JSON request and write the JSON `Verdict` to the result buffer.
#[no_mangle]
pub extern "C" fn zasp_engine_eval_ml_score_json(
    handle: u32,
    req_ptr: *const u8,
    req_len: usize,
) -> i32 {
    let Some(raw) = read_utf8(req_ptr, req_len) else {
        let _ = set_result(br#"{"action":"allow"}"#.to_vec());
        return -1;
    };
    let Ok(wire) = serde_json::from_str::<WireMlScoreRequest>(raw) else {
        let _ = set_result(br#"{"action":"allow"}"#.to_vec());
        return -1;
    };
    let guard = match engines().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let Some(engine) = guard.get(&handle) else {
        let _ = set_result(br#"{"action":"allow"}"#.to_vec());
        return -1;
    };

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
    let json = serde_json::to_vec(&verdict).unwrap_or_else(|_| br#"{"action":"allow"}"#.to_vec());
    let _ = set_result(json);
    0
}
