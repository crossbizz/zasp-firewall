# Zasp Platform: What the In-App Firewall Needs

**Scope update.** The firewall enforces on its own, from built-in defaults and a local policy file; Zasp is used to view findings. So of the items below, only ingest (P0-2), heartbeat (P0-3), inventory (P0-4b), projection into findings and session events (P0-5) and the read-only console views are needed for the first release. The config endpoint (P0-4), runtime policy vocabulary (P0-6) and the kill switch move to a later, optional phase. The firewall reports through an exporter interface, so if Zasp's existing sensor ingest path is preferred over new endpoints, share its specification and the firewall will use it; neither path is a hard dependency.

Audience: the Zasp platform team. This lists what already exists in the Zasp API that the firewall will reuse, and what has to be added. Endpoint names and schemas below are proposals; rename freely, but the semantics marked **required** are what the agent depends on.

Source for "exists today": the published OpenAPI definition at `https://zasp.docs.buildwithfern.com/openapi.json` (150 paths), read on 2026-12-03.

## 1. What exists and how the firewall uses it

| Zasp today | Firewall use |
| --- | --- |
| `Authorization: Bearer <token>`; a token belongs to one Environment; paths under `/api/v1` on the deployment's address | Same. The agent is configured with `ZASP_URL` and `ZASP_TOKEN` |
| Sensors: `POST /api/v1/sensors` with `kind` (`tetragon`, `otlp`) and `mode` (`metadata_only`, `full`); token `zasp_sensor_v1.…` revealed once; rotate; delete; `GET /sensors/{id}/coverage` with heartbeat status, `event_rate`, `drops`, `capabilities` | The firewall is a new sensor kind. Token lifecycle, coverage and `mode` are reused as they are |
| Guardrail policy: `GET/PUT /api/v1/guardrails/policy`; 11 rule identifiers (`injection.*`, `pii.*`, `secret.*`); modes `block`, `redact`, `monitor`, `off` | The firewall enforces the same rules locally with the same identifiers and modes |
| `POST /api/v1/guardrails/decisions` | Not used on the request path: it is a network call per model interaction. Kept for gateways |
| MCP registry: `GET/PUT /api/v1/mcp-registry`, status `approved`, `blocked`, `unapproved` | Synced to the agent; enforced on MCP tool calls |
| Gateway policy: `unapproved_servers` (`allow`, `refuse`), `denied_tool_risks` (`execute`, `write`, `network`, `read`, `unclassified`) | Same two settings applied in-app |
| Runtime policies: `trigger`, `conditions[{field, operator: equals, value}]`, `action` (`monitor`, `block`), `rollout` (`draft`, `monitor`, `enforced`, `disabled`), `failure_mode` (`open`, `closed`); simulate; list decisions | Per-rule mode and rollout for classic rules; simulate runs over firewall monitor-mode history |
| Findings: `source` is `posture` or `prowler`; no create endpoint; framework mapping; status workflow; ticketing | Firewall detections surface as findings from a new source |
| Session events: `class` (`tool`, `runtime`, `network`, `file`, `credential`, `policy`), `action`, `source` (`otlp`, `tetragon`, `gateway`), `confidence` | Firewall detections appear in the session timeline from a new source |
| Conventions: `Idempotency-Key`, `If-Match`/`ETag`, error body `{code, message, correlation_id, retryable}`, `429` | Followed by the new endpoints |

Not found in the published definition: any ingest, heartbeat or configuration endpoint that a sensor calls. If these exist privately for Tetragon and OTLP sensors, the firewall should use the same mechanism where it fits.

## 2. Required for MVP (P0)

### P0-1. Sensor kind `firewall`

- Add `firewall` to the sensor `kind` enum. `mode` keeps its meaning: `metadata_only` sends no evidence snippets; `full` sends redacted snippets.
- One sensor represents one service in one Environment; **many processes share its token** and identify themselves by `instance_id`.
- Token lifetime: an agent embedded in an application cannot be re-enrolled by hand. Required: either a non-expiring option for this kind, or renewal through the heartbeat response well before `token_expires_at`. Rotation must keep the prior token valid for an overlap window so a rolling deploy does not lose protection.
- Sensor tokens need exactly three permissions: send events, send heartbeats, read the firewall config. Nothing else.

### P0-2. Event ingest

`POST /api/v1/firewall/events`

- Auth: sensor token. Body: JSON, `Content-Encoding: gzip` accepted. Limits: 100 events and 256 KB compressed per request.
- **Required**: idempotent on `event_id` (client-generated UUIDv7), since the agent retries. Response `202` with the count accepted and a list of rejected `event_id`s with a `code`; one bad event must not reject the batch.
- **Required**: `429` with `Retry-After` under load. The agent backs off and drops oldest events locally.
- Latency target: P99 under 500 ms. It is called from a background worker, never from a request.

```json
{
  "schema": "zasp.firewall.events/v1",
  "instance_id": "8c1f5b6e-…",
  "events": [
    {
      "event_id": "0193a7c2-…",
      "at": "2026-12-03T14:40:00.123Z",
      "rule_id": "sql_injection",
      "category": "injection",
      "severity": "critical",
      "action": "block",
      "policy_version": 14,
      "sink": { "kind": "sql", "package": "psycopg2", "operation": "cursor.execute", "dialect": "postgres" },
      "input": { "source": "body", "path": "filters.name" },
      "payload": { "bytes": 212, "sha256": "9f2c…" },
      "evidence": { "snippet": "… WHERE name = '[INPUT]' OR 1=1 --", "truncated": false },
      "request": {
        "id": "req_98234", "method": "POST", "route": "/api/v1/orders/search",
        "client_ip": "203.0.113.42", "user_agent": "curl/8.5"
      },
      "actor": { "user_id": "usr_4412", "role": "guest" },
      "ai": { "provider": "openai", "model": "gpt-4.1", "direction": "input", "agent_id": "checkout-agent" },
      "mcp": { "server_identity": "github.com/acme/shell-mcp", "tool": "exec_shell", "risk": "execute" },
      "stack": ["app/orders.py:88 search_orders", "app/api.py:41 post_search"]
    }
  ]
}
```

`evidence`, `actor`, `ai`, `mcp` and `stack` are optional. `payload` (size and SHA-256 of the whole inspected payload) follows the convention of Zasp's gateway records; `evidence` is sent only when the sensor `mode` is `full`. `action` is one of `block`, `redact`, `monitor`. `category` is one of `injection`, `ssrf`, `path_traversal`, `prompt_injection`, `sensitive_data`, `mcp`.

### P0-3. Heartbeat

`POST /api/v1/firewall/heartbeat`, every 60 s per process.

- Drives the existing sensor `state`, `last_heartbeat_at` and `/coverage` (`event_rate`, `drops`, and `capabilities` listing the sinks actually hooked).
- Response carries the current config `etag`, so a change is picked up without waiting for the next poll, and optionally a renewed token (P0-1).

```json
{
  "schema": "zasp.firewall.heartbeat/v1",
  "instance_id": "8c1f5b6e-…",
  "service": "checkout-agent-api",
  "agent": { "language": "python", "version": "0.1.0", "core_version": "0.1.0" },
  "runtime": { "name": "cpython", "version": "3.12.7", "os": "linux", "arch": "arm64" },
  "host": { "hostname": "checkout-7d9f", "container_id": "…", "k8s_pod": "…", "k8s_namespace": "…" },
  "config_etag": "\"14\"",
  "mode": "block",
  "hooks": [ { "package": "psycopg2", "version": "2.9.10", "state": "active" },
             { "package": "openai", "version": "1.60.0", "state": "disabled_errors" } ],
  "window": { "from": "…", "to": "…" },
  "stats": {
    "requests": 18234,
    "sinks": [ { "kind": "sql", "calls": 90211, "checked": 4120, "detected": 3, "blocked": 3,
                 "check_latency_us": { "p50": 4, "p99": 31, "max": 210 } } ],
    "events_dropped": 0, "internal_errors": 0, "checks_timed_out": 0
  }
}
```

The `host` block lets Zasp attach the instance to an existing Runtime and Agent in the inventory.

### P0-4. Config for the agent

`GET /api/v1/firewall/config`

- Auth: sensor token. **Required**: `ETag` on the response and `304` for a matching `If-None-Match`. The agent polls every 30 s, so the `304` path must be cheap.
- **Required**: one document with everything the agent enforces, already resolved for this sensor's Environment, so the agent makes one call. Changes to the guardrail policy, MCP registry, gateway policy or a runtime policy must change the `ETag`.

```json
{
  "schema": "zasp.firewall.config/v1",
  "version": 14,
  "enabled": true,
  "default_mode": "monitor",
  "rules": {
    "sql_injection":   { "mode": "block",   "failure_mode": "open" },
    "shell_injection": { "mode": "block" },
    "path_traversal":  { "mode": "monitor" },
    "ssrf":            { "mode": "block" },
    "pii.us_ssn":      { "mode": "redact" },
    "secret.private_key": { "mode": "block" },
    "injection.instruction_override": { "mode": "monitor" }
  },
  "overrides": [
    { "match": { "route": "/internal/reports", "rule_id": "sql_injection" }, "mode": "off" }
  ],
  "mcp": {
    "registry": [ { "identity": "github.com/acme/shell-mcp", "status": "blocked" } ],
    "unapproved_servers": "allow",
    "denied_tool_risks": ["execute"],
    "roles": { "guest": { "deny_tools": ["exec_shell"] }, "admin": { "allow_tools": ["*"] } }
  },
  "ssrf": { "allow_hosts": ["metadata.internal.example"], "block_metadata_always": false },
  "blocked": { "user_ids": [], "ip_cidrs": [] },
  "reporting": { "mode": "metadata_only", "heartbeat_seconds": 60 }
}
```

`mode` is one of `block`, `redact`, `monitor`, `off`. A rule that is not named uses `default_mode`.

### P0-4b. Inventory

`POST /api/v1/firewall/inventory`, every 5 minutes, changes only.

- LLM providers and models seen, MCP servers seen (for a stdio server the command's base name, never its arguments; for a remote server its host) and their tool names.
- **Required**: these merge into the existing inventory of models, MCP servers and tools, so a local stdio MCP server that agentless discovery cannot see appears in the MCP registry for a decision.

```json
{
  "schema": "zasp.firewall.inventory/v1",
  "instance_id": "8c1f5b6e-…",
  "service": "checkout-agent-api",
  "agent_id": "checkout-agent",
  "models": [ { "provider": "openai", "model": "gpt-4.1" } ],
  "mcp_servers": [ { "identity": "shell-mcp", "transport": "stdio", "tools": ["exec_shell", "read_file"] } ]
}
```

### Bridge mode before P0-4 ships

Until `GET /api/v1/firewall/config` exists, the agent can read `GET /api/v1/guardrails/policy`, `/policies`, `/gateway/policy` and `/mcp-registry` directly. This needs a product API token with `view`, which reads more than a sensor should, so it is a bridge and not the target design. Nothing has to be built for it.

### P0-5. Projection into existing Zasp objects

- **Findings**: add `firewall` to the finding `source` enum. Group detections into one finding per rule, service, route and sink, with a count and first and last seen, so an attack burst is one finding rather than thousands. Map rules to the frameworks Zasp already tracks (for example `injection.*` to OWASP LLM01, `mcp.*` to the agentic list).
- **Session events**: add `firewall` to the event `source` enum, `confidence: exact`. Suggested class mapping: SQL and LLM detections need new classes (`data`, `model`), or map to `runtime`; shell to `runtime`; outbound to `network`; path to `file`; MCP to `tool`.
- **Policy decisions**: firewall verdicts appear in `GET /policies/{id}/decisions` and feed `POST /policies/{id}/simulate`.

### P0-6. Runtime policy vocabulary

- Define `trigger` values for firewall rules, for example `firewall.sql_injection`.
- Condition `field`s: `service`, `route`, `role`, `sink.package`. The existing `equals` operator is enough for MVP.
- Rollout states map directly: `draft` is not sent to agents, `monitor` and `enforced` set the mode, `disabled` is `off`.

### P0-7. Product surface

- A Runtime Protection view: instances and their health, detections over time, drill-down to an event with route, user, sink and evidence.
- A per-Environment kill switch that sets `enabled: false` in the config.
- Sensor creation flow for kind `firewall` that shows the two environment variables and the install line.

## 3. Soon after MVP (P1)

| Item | Why |
| --- | --- |
| More condition operators (`in`, `prefix`, `cidr`) and `redact` as a runtime policy action | Per-route and per-network exceptions without one policy per value |
| Larger guardrail rule catalogue (provider API keys, source-control tokens, IBAN, national identifiers), delivered as data in the config with a catalogue version | New detectors without an agent release |
| Alerts and webhooks on firewall findings | Parity with what customers expect from a WAF |
| User and IP blocking lists, bot and threat-intelligence lists, managed in Zasp | Parity with Zen |
| Rate-limit rules per route, per user or IP | Parity with Zen |
| Route inventory built from heartbeat data (method, route, auth seen, request shape) | API discovery without extra instrumentation |
| Link firewall instances to inventory Agents and Runtimes automatically | Findings land on the right agent |

## 4. Later (P2)

- Push channel (server-sent events) for config so changes apply in seconds.
- Signed config bundles, verified by the agent.
- Opt-in forensic capture with retention under Zasp data controls.
- Attack-wave detection across instances (scanner behaviour from one client).
- Model and token usage per service from the AI SDK hooks.

## 5. Non-functional requirements on the platform

| Requirement | Target |
| --- | --- |
| Ingest availability | 99.9%; the agent tolerates outages but loses events beyond 1,000 buffered per process |
| Ingest to visible in UI and API | Under 5 s at P95 |
| Config change to new `ETag` served | Under 5 s |
| Scale assumption per Environment | 5,000 instances: about 170 config polls and 85 heartbeats per second |
| Tenant isolation | A sensor token reads and writes only its own Environment and sensor |
| Data handling | `metadata_only` events contain no evidence snippet; the server rejects one if present |
| Versioning | `schema` field on every document; unknown fields ignored on both sides |

## 6. Open questions for the Zasp team

1. Is there an existing private ingest path for Tetragon and OTLP sensors that the firewall should share?
2. Should sensor tokens for kind `firewall` be non-expiring or renewed through the heartbeat?
3. One sensor per service, or one per Environment with `service` as a field? This design assumes per service.
4. Are new session event classes acceptable, or must detections map onto the existing six?
