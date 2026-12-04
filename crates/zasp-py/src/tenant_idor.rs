//! Thin PyO3 JSON bridge for SQL AST-based Tenant IDOR checks (type conversion only).

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use serde::Deserialize;
use std::collections::BTreeMap;
use zasp_core::event::{ActorInfo, RequestInfo};
use zasp_core::{Engine, TenantIdorCheckRequest};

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

pub(crate) fn check_tenant_idor_json(engine: &Engine, request_json: &str) -> PyResult<String> {
    let wire: WireTenantIdorCheckRequest = serde_json::from_str(request_json)
        .map_err(|err| PyValueError::new_err(format!("invalid tenant_idor check JSON: {err}")))?;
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
    Ok(serde_json::to_string(&verdict).unwrap_or_else(|_| r#"{"action":"allow"}"#.to_string()))
}
