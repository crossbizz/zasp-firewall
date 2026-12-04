//! Thin PyO3 JSON bridge for ingress access control (blocked users, IP/CIDR ranges, bot lists).

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use serde::Deserialize;
use zasp_core::event::{ActorInfo, RequestInfo};
use zasp_core::{AttackWaveHitRequest, Engine, IngressCheckRequest, RateLimitCheckRequest};

#[derive(Debug, Deserialize)]
struct WireIngressCheckRequest {
    #[serde(default)]
    client_ip: Option<String>,
    #[serde(default)]
    forwarded_for: Option<String>,
    #[serde(default)]
    user_agent: Option<String>,
    #[serde(default)]
    user_id: Option<String>,
    #[serde(default)]
    route: Option<String>,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    service: Option<String>,
    #[serde(default)]
    sink_package: Option<String>,
    #[serde(default)]
    request: Option<RequestInfo>,
    #[serde(default)]
    actor: Option<ActorInfo>,
    #[serde(default)]
    event_id: Option<String>,
    #[serde(default)]
    timestamp: Option<String>,
    #[serde(default)]
    now_ms: Option<u64>,
}

pub(crate) fn check_ingress_json(engine: &Engine, request_json: &str) -> PyResult<String> {
    let wire: WireIngressCheckRequest = serde_json::from_str(request_json)
        .map_err(|err| PyValueError::new_err(format!("invalid ingress check JSON: {err}")))?;
    let req = IngressCheckRequest {
        client_ip: wire.client_ip.as_deref(),
        forwarded_for: wire.forwarded_for.as_deref(),
        user_agent: wire.user_agent.as_deref(),
        user_id: wire.user_id.as_deref(),
        route: wire.route.as_deref(),
        method: wire.method.as_deref(),
        service: wire.service.as_deref(),
        sink_package: wire.sink_package.as_deref().unwrap_or("ingress"),
        request: wire.request,
        actor: wire.actor,
        event_id: wire.event_id.unwrap_or_default(),
        timestamp: wire
            .timestamp
            .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string()),
    };
    let verdict = match wire.now_ms {
        Some(now_ms) => engine.check_ingress_at(&req, now_ms),
        None => engine.check_ingress(&req),
    };
    Ok(serde_json::to_string(&verdict).unwrap_or_else(|_| r#"{"action":"allow"}"#.to_string()))
}

#[derive(Debug, Deserialize)]
struct WireAttackWaveHitRequest {
    #[serde(default)]
    client_ip: Option<String>,
    #[serde(default)]
    forwarded_for: Option<String>,
    #[serde(default)]
    user_id: Option<String>,
    rule_id: String,
    #[serde(default)]
    route: Option<String>,
    #[serde(default)]
    method: Option<String>,
    now_ms: u64,
    #[serde(default)]
    service: Option<String>,
    #[serde(default)]
    sink_package: Option<String>,
    #[serde(default)]
    request: Option<RequestInfo>,
    #[serde(default)]
    actor: Option<ActorInfo>,
    #[serde(default)]
    event_id: Option<String>,
    #[serde(default)]
    timestamp: Option<String>,
}

pub(crate) fn record_attack_wave_hit_json(engine: &Engine, request_json: &str) -> PyResult<String> {
    let wire: WireAttackWaveHitRequest = serde_json::from_str(request_json)
        .map_err(|err| PyValueError::new_err(format!("invalid attack wave hit JSON: {err}")))?;
    let req = AttackWaveHitRequest {
        client_ip: wire.client_ip.as_deref(),
        forwarded_for: wire.forwarded_for.as_deref(),
        user_id: wire.user_id.as_deref(),
        rule_id: &wire.rule_id,
        route: wire.route.as_deref(),
        method: wire.method.as_deref(),
        now_ms: wire.now_ms,
        service: wire.service.as_deref(),
        sink_package: wire.sink_package.as_deref().unwrap_or("ingress"),
        request: wire.request,
        actor: wire.actor,
        event_id: wire.event_id.unwrap_or_default(),
        timestamp: wire
            .timestamp
            .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string()),
    };
    let decision = engine.record_attack_wave_hit(&req);
    Ok(serde_json::to_string(&decision).unwrap_or_else(|_| {
        r#"{"triggered":false,"wave_active":false,"action":"allow","detections":0}"#.to_string()
    }))
}

#[derive(Debug, Deserialize)]
struct WireRateLimitCheckRequest {
    route: String,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    client_ip: Option<String>,
    #[serde(default)]
    forwarded_for: Option<String>,
    #[serde(default)]
    user_id: Option<String>,
    now_ms: u64,
    #[serde(default)]
    user_only: bool,
    #[serde(default)]
    service: Option<String>,
    #[serde(default)]
    sink_package: Option<String>,
    #[serde(default)]
    request: Option<RequestInfo>,
    #[serde(default)]
    actor: Option<ActorInfo>,
    #[serde(default)]
    event_id: Option<String>,
    #[serde(default)]
    timestamp: Option<String>,
}

pub(crate) fn check_rate_limit_json(engine: &Engine, request_json: &str) -> PyResult<String> {
    let wire: WireRateLimitCheckRequest = serde_json::from_str(request_json)
        .map_err(|err| PyValueError::new_err(format!("invalid rate limit check JSON: {err}")))?;
    let req = RateLimitCheckRequest {
        route: &wire.route,
        method: wire.method.as_deref().unwrap_or("GET"),
        client_ip: wire.client_ip.as_deref(),
        forwarded_for: wire.forwarded_for.as_deref(),
        user_id: wire.user_id.as_deref(),
        now_ms: wire.now_ms,
        user_only: wire.user_only,
        service: wire.service.as_deref(),
        sink_package: wire.sink_package.as_deref().unwrap_or("ingress"),
        request: wire.request,
        actor: wire.actor,
        event_id: wire.event_id.unwrap_or_default(),
        timestamp: wire
            .timestamp
            .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string()),
    };
    let verdict = engine.check_rate_limit(&req);
    Ok(serde_json::to_string(&verdict).unwrap_or_else(|_| r#"{"action":"allow"}"#.to_string()))
}
