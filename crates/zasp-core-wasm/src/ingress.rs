//! WebAssembly ABI exports for ingress access control (blocked users, IP/CIDR ranges, bot lists).
//!
//! Type conversion only; zero policy/detection logic lives here.

use crate::{engines, read_utf8, set_result};
use serde::Deserialize;
use zasp_core::event::{ActorInfo, RequestInfo};
use zasp_core::{AttackWaveHitRequest, IngressCheckRequest, RateLimitCheckRequest};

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

/// Return `1` when active config has ingress access-control rules, `0` otherwise.
#[no_mangle]
pub extern "C" fn zasp_engine_has_ingress_rules(handle: u32) -> i32 {
    let guard = match engines().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let Some(engine) = guard.get(&handle) else {
        return 0;
    };
    if engine.has_ingress_rules() {
        1
    } else {
        0
    }
}

/// Evaluate a JSON-encoded `WireIngressCheckRequest` and write the JSON `Verdict` to the result buffer.
#[no_mangle]
pub extern "C" fn zasp_engine_check_ingress_json(
    handle: u32,
    req_ptr: *const u8,
    req_len: usize,
) -> i32 {
    let Some(raw) = read_utf8(req_ptr, req_len) else {
        let _ = set_result(br#"{"action":"allow"}"#.to_vec());
        return -1;
    };
    let Ok(wire) = serde_json::from_str::<WireIngressCheckRequest>(raw) else {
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
    if verdict.action == zasp_core::Action::Allow {
        let _ = set_result(br#"{"action":"allow"}"#.to_vec());
        return 0;
    }
    let json = serde_json::to_vec(&verdict).unwrap_or_else(|_| br#"{"action":"allow"}"#.to_vec());
    let _ = set_result(json);
    1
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

/// Record an attack detection into the bounded sliding-window correlator and write the JSON
/// `AttackWaveDecision` to the result buffer.
#[no_mangle]
pub extern "C" fn zasp_engine_record_attack_wave_hit_json(
    handle: u32,
    req_ptr: *const u8,
    req_len: usize,
) -> i32 {
    let fallback = br#"{"triggered":false,"wave_active":false,"action":"allow","detections":0}"#;
    let Some(raw) = read_utf8(req_ptr, req_len) else {
        let _ = set_result(fallback.to_vec());
        return -1;
    };
    let Ok(wire) = serde_json::from_str::<WireAttackWaveHitRequest>(raw) else {
        let _ = set_result(fallback.to_vec());
        return -1;
    };
    let guard = match engines().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let Some(engine) = guard.get(&handle) else {
        let _ = set_result(fallback.to_vec());
        return -1;
    };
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
    let json = serde_json::to_vec(&decision).unwrap_or_else(|_| fallback.to_vec());
    let _ = set_result(json);
    if decision.triggered {
        1
    } else {
        0
    }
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

/// Return `1` when active config has rate-limit rules, `0` otherwise.
#[no_mangle]
pub extern "C" fn zasp_engine_has_rate_limits(handle: u32) -> i32 {
    let guard = match engines().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let Some(engine) = guard.get(&handle) else {
        return 0;
    };
    if engine.has_rate_limits() {
        1
    } else {
        0
    }
}

/// Evaluate a JSON-encoded `WireRateLimitCheckRequest` and write the JSON `RateLimitVerdict`.
#[no_mangle]
pub extern "C" fn zasp_engine_check_rate_limit_json(
    handle: u32,
    req_ptr: *const u8,
    req_len: usize,
) -> i32 {
    let Some(raw) = read_utf8(req_ptr, req_len) else {
        let _ = set_result(br#"{"action":"allow"}"#.to_vec());
        return -1;
    };
    let Ok(wire) = serde_json::from_str::<WireRateLimitCheckRequest>(raw) else {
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
    if verdict.action == zasp_core::Action::Allow {
        let _ = set_result(br#"{"action":"allow"}"#.to_vec());
        return 0;
    }
    let json = serde_json::to_vec(&verdict).unwrap_or_else(|_| br#"{"action":"allow"}"#.to_vec());
    let _ = set_result(json);
    1
}
