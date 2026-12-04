//! WebAssembly ABI exports for SQL AST-based Tenant IDOR checks (type conversion only).

use crate::{engines, read_utf8, set_result};
use serde::Deserialize;
use std::collections::BTreeMap;
use zasp_core::event::{ActorInfo, RequestInfo};
use zasp_core::TenantIdorCheckRequest;

#[derive(Debug, Deserialize)]
struct WireTenantIdorCheckRequest {
    sql: String,
    #[serde(default)]
    dialect: Option<String>,
    #[serde(default)]
    tenant_id: Option<String>,
    #[serde(default)]
    params: Option<Vec<String>>,
    #[serde(default)]
    named_params: Option<BTreeMap<String, String>>,
    #[serde(default)]
    sink_package: Option<String>,
    #[serde(default)]
    sink_operation: Option<String>,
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

/// Return `1` when active config has tenant IDOR rules enabled, `0` otherwise.
#[no_mangle]
pub extern "C" fn zasp_engine_has_tenant_idor_rules(handle: u32) -> i32 {
    let guard = match engines().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let Some(engine) = guard.get(&handle) else {
        return 0;
    };
    if engine.has_tenant_idor_rules() {
        1
    } else {
        0
    }
}

/// Return count of unparseable SQL queries touching protected tables that failed open.
#[no_mangle]
pub extern "C" fn zasp_engine_unparseable_sql_count(handle: u32) -> u32 {
    let guard = match engines().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    guard
        .get(&handle)
        .map(|e| e.unparseable_sql_count() as u32)
        .unwrap_or(0)
}

/// Evaluate a JSON-encoded `WireTenantIdorCheckRequest` and write the JSON `Verdict`.
#[no_mangle]
pub extern "C" fn zasp_engine_check_tenant_idor_json(
    handle: u32,
    req_ptr: *const u8,
    req_len: usize,
) -> i32 {
    let Some(raw) = read_utf8(req_ptr, req_len) else {
        let _ = set_result(br#"{"action":"allow"}"#.to_vec());
        return -1;
    };
    let Ok(wire) = serde_json::from_str::<WireTenantIdorCheckRequest>(raw) else {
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

    let req = TenantIdorCheckRequest {
        sql: &wire.sql,
        dialect: wire.dialect.as_deref(),
        tenant_id: wire.tenant_id.as_deref(),
        params: wire.params.as_deref(),
        named_params: wire.named_params.as_ref(),
        sink_package: wire.sink_package.as_deref().unwrap_or("sql"),
        sink_operation: wire.sink_operation.as_deref().unwrap_or("execute"),
        service: wire.service.as_deref(),
        request: wire.request,
        actor: wire.actor,
        event_id: wire.event_id.as_deref(),
        timestamp: wire.timestamp.as_deref(),
    };
    let verdict = engine.check_tenant_idor(&req);
    if verdict.action == zasp_core::Action::Allow {
        let _ = set_result(br#"{"action":"allow"}"#.to_vec());
        return 0;
    }
    let json = serde_json::to_vec(&verdict).unwrap_or_else(|_| br#"{"action":"allow"}"#.to_vec());
    let _ = set_result(json);
    1
}
