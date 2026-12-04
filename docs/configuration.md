# Configuration

`zasp-firewall` needs no configuration file to start. By default it enforces classic sink rules in `block` mode, redacts PII and generic API keys on LLM traffic, blocks private keys and AWS keys, monitors heuristic prompt injection (escalating to `block` on `tool_result`), and makes zero outbound network calls.

Use environment variables for deployment settings and `zasp-firewall.toml` for fine-grained policy.

## Environment variables

| Variable | Default | Description |
| --- | --- | --- |
| `ZASP_FIREWALL_MODE` | `block` | Global mode: `block`, `monitor`, or `off`. Applied when `[firewall].mode` is omitted from TOML. |
| `ZASP_FIREWALL_DISABLED` | unset | Set to `1`, `true`, or `yes` to disable all enforcement (local kill switch). |
| `ZASP_FIREWALL_POLICY_FILE` | `./zasp-firewall.toml` (if present) | Path to a local TOML policy file. |
| `ZASP_POLICY_POLL_INTERVAL_MS` | `250` | Local policy file poll interval in ms (clamped to `20`-`60000`). |
| `ZASP_FIREWALL_LOG_FILE` | unset | Path to append local JSONL records (`events`, `heartbeat`, `inventory`). Overridden by `[reporting].file_path` in TOML when set. |
| `ZASP_SERVICE` | current directory name (or `app`) | Service identifier attached to events and heartbeats. |
| `ZASP_CHECK_DEADLINE_MS` | `25` | Per-check deadline budget in ms. Checks exceeding this fail open. |
| `ZASP_URL` | unset | Optional Zasp platform base URL. No HTTP requests are made unless both `ZASP_URL` and `ZASP_TOKEN` are set. |
| `ZASP_TOKEN` | unset | Optional Zasp bearer token. Automatically redacted as `[REDACTED_TOKEN]` in logs. |
| `ZASP_FLUSH_INTERVAL_MS` | `1000` | Background event batch flush interval in ms (clamped to `20`-`60000`). |
| `ZASP_HEARTBEAT_INTERVAL_MS` | `[reporting].heartbeat_seconds` (`60`s) | Override heartbeat interval in ms. |
| `ZASP_FIREWALL_REMOTE_POLICY` | unset (`false`) | Set to `1`, `true`, or `yes` to opt into polling `GET /api/v1/firewall/config`. Requires `ZASP_URL` and `ZASP_TOKEN`. |
| `ZASP_FIREWALL_REMOTE_POLICY_INTERVAL_SECS` | `30` | Remote policy poll interval in seconds. |
| `ZASP_FIREWALL_REMOTE_POLICY_INTERVAL_MS` | `30000` | Remote policy poll interval in ms (takes precedence over `..._INTERVAL_SECS`, min `20`). |
| `ZASP_NEXT_DIST_DIR` | `.next` | Next.js build output directory checked for bundler bypass detection (Node.js). |
| `ZASP_NEXT_EXTERNALIZED` | unset | Set to `1` to acknowledge custom Next.js externalization without a manifest file (Node.js). |

Container and Kubernetes metadata are picked up automatically when present: `CONTAINER_ID`, `POD_NAME` (or `K8S_POD_NAME`), and `POD_NAMESPACE` (or `K8S_NAMESPACE`).

## Policy loading and live reload

1. On startup, the agent loads environment defaults, then checks `ZASP_FIREWALL_POLICY_FILE` (or `./zasp-firewall.toml` in the working directory).
2. A background watcher monitors the file off the request hot path and reloads on SHA-256 content change.
3. Every candidate policy is parsed and validated strictly inside `zasp-core` before swapping atomically.
4. If an edit contains invalid TOML, unknown sections, unknown keys, or out-of-range values, the reload is rejected with a warning log and the previous active policy stays in effect without interruption.

## Complete `zasp-firewall.toml` reference

Only the top-level sections documented below are accepted. Unknown sections or keys fail validation.

```toml
[firewall]
mode = "block"          # "block" | "monitor" | "off"
enabled = true          # false activates kill_switch
kill_switch = false     # true disables all rules immediately
version = 1             # optional integer >= 0 (auto-increments if omitted)

[rules]
sql_injection = "block"
shell_injection = { mode = "block", failure_mode = "open" }
path_traversal = "block"
ssrf = "block"
nosql_injection = "block"
prototype_pollution = "block"
# Nested tables flatten with dots:
# [rules.pii]
# us_ssn = "block"

[guardrails]
"pii.us_ssn" = "redact"
"pii.credit_card" = "redact"
"pii.email" = "redact"
"pii.phone" = "redact"
"secret.private_key" = "block"
"secret.aws_access_key" = "block"
"secret.generic_api_key" = "redact"
"injection.instruction_override" = "monitor"
"injection.role_switch" = "monitor"
"injection.prompt_extraction" = "monitor"
"injection.jailbreak" = "monitor"
"ml.prompt_injection" = "monitor"
tool_result_injection_mode = "block" # "block" | "redact" | "monitor" | "off"
ml_injection_threshold = 0.50        # float in (0.0, 1.0]; or ml_injection_threshold_bps = 5000

[[exceptions]]          # alias: [[overrides]]
route = "/internal/reports"
method = "POST"
rule = "sql_injection"  # alias: rule_id
mode = "monitor"        # defaults to "off" when omitted

[[exceptions]]
route = "/admin/export"
role = "analyst"
sink_package = "psycopg2"
service = "billing"
mode = "off"

[mcp]
unapproved_servers = "refuse"        # "allow" | "monitor" | "refuse" (aliases: "block", "deny")
denied_tool_risks = ["execute"]      # read, network, write, destructive, credentials, execute, unclassified
max_risk = "write"
default_deny = false
scan_descriptions = true
scan_arguments = true

[mcp.tool_risks]
run_migration = "destructive"
"docs-mcp:export_all" = "write"

[[mcp.registry]]
identity = "docs-mcp"                # exact match or glob (*, ?)
status = "approved"                  # "approved" | "unapproved" | "blocked" (alias: "revoked")

[[mcp.registry]]
identity = "untrusted-*"
status = "blocked"

[mcp.roles.viewer]
allow_tools = ["docs-mcp:read_*", "search_*"]
deny_tools = ["*:delete_*"]
denied_tool_risks = ["destructive", "execute"]
max_risk = "read"
default_deny = true

[ingress]               # aliases: [access], [blocked]
blocked_users = ["usr_suspended"]    # alias: user_ids
blocked_ips = ["203.0.113.0/24"]     # alias: ip_cidrs (strict IPv4/IPv6 CIDR)
blocked_bots = ["bad-scraper"]       # alias: bots (case-insensitive substring)
block_known_scanners = true          # sqlmap, nikto, nuclei, nmap, burpsuite, etc.
trusted_proxies = ["10.0.0.0/8"]     # CIDRs allowed to supply X-Forwarded-For
trust_forwarded_headers = false      # only honor X-Forwarded-For from trusted proxies when true
mode = "block"                       # "block" | "monitor" | "off"

[[rate_limits]]
route = "/login"                     # exact path, "/prefix/*", or "*"
method = "POST"                      # optional HTTP method or "*"
key = "ip"                           # "ip" | "user" | "ip_or_user"
max_requests = 10                    # integer >= 1
window_secs = 60                     # integer in 1..=86400
mode = "block"                       # optional: "block" | "monitor" | "off"

[attack_wave]
enabled = true
mode = "monitor"                     # "monitor" (default) | "block" (opt-in) | "off"
threshold = 5                        # detections per source inside window_secs (1..=100000)
window_secs = 60                     # sliding window in seconds (1..=86400)
cooldown_secs = 300                  # suppression / block cooldown in seconds (1..=86400)

[tenant_idor]
mode = "monitor"                     # "monitor" (default) | "block" | "off"
protected_tables = [
  "orders",                                                    # defaults tenant_column to "tenant_id"
  { table = "invoices", tenant_column = "org_id" },
  { table = "payments", tenant_column = "tenant_id", schema = "billing" },
]

[reporting]
mode = "metadata_only"               # "metadata_only" (default) | "full"
heartbeat_seconds = 60               # integer in 5..=86400
file_path = "./zasp-events.jsonl"    # alias: log_file

[limits]
check_deadline_ms = 25               # integer in 1..=60000
event_buffer_capacity = 1000         # integer in 1..=100000 (drop-oldest ring buffer)
max_payload_scan_bytes = 262144      # integer in 1024..=10485760 (256 KB default)
```

### Rule override precedence

When evaluating a rule, `zasp-core` resolves the effective mode in this order:

1. Global kill switch (`enabled = false`, `kill_switch = true`, or `ZASP_FIREWALL_DISABLED=1`) returns `off`.
2. Matching `[[exceptions]]` / `[[overrides]]` entry (last matching entry wins; all specified criteria must match).
3. Explicit entry in `[rules]` or `[guardrails]`.
4. Section-level mode where applicable (`[ingress].mode`, `[[rate_limits]].mode`, `[attack_wave].mode`, `[tenant_idor].mode`).
5. Global `[firewall].mode` (`tenant_idor` and `attack_wave` keep their `monitor` default unless explicitly configured to `block`).

## Local JSONL audit export

Set `ZASP_FIREWALL_LOG_FILE=/var/log/zasp-events.jsonl` or `[reporting].file_path` to record detections, heartbeats, and route/MCP/model inventory locally without any external server.

Each line is a JSON object tagged with `"kind"`: `"events"`, `"heartbeat"`, or `"inventory"`. In the default `metadata_only` mode, the exporter strips any `evidence` field and never writes raw queries, prompts, or secrets.

If both `ZASP_FIREWALL_LOG_FILE` and `ZASP_URL`+`ZASP_TOKEN` are set, the agent uses a `CompositeExporter` and writes to both destinations.

## Optional Zasp platform reporting

Setting both `ZASP_URL` and `ZASP_TOKEN` enables background HTTPS reporting:

- `POST /api/v1/firewall/events` (gzipped JSON batches up to 100 events)
- `POST /api/v1/firewall/heartbeat` (liveness, active hooks, sink latency percentiles, policy hash)
- `POST /api/v1/firewall/inventory` (observed routes, models, MCP servers)

Reporting runs on a background thread (Python) or unref'd timer (Node.js), respects `Retry-After` with exponential backoff, drops oldest batches if the bounded queue fills, and never blocks HTTP requests. Calling `shutdown()` flushes pending batches within a 500 ms cap.

## Opt-in remote policy polling

Remote policy updates are disabled by default even when `ZASP_URL` and `ZASP_TOKEN` are configured. To enable polling:

```bash
export ZASP_URL="https://api.zasp.example"
export ZASP_TOKEN="zasp_live_..."
export ZASP_FIREWALL_REMOTE_POLICY=1
export ZASP_FIREWALL_REMOTE_POLICY_INTERVAL_SECS=30
```

Behavior:

- Sends `GET /api/v1/firewall/config` with `Authorization: Bearer <token>` and `If-None-Match: <etag>` on subsequent polls.
- Treats `304 Not Modified` as a no-op with zero config churn.
- Validates every `200 OK` JSON response strictly against `zasp.firewall.config/v1` inside `zasp-core` before swapping.
- Keeps the previous policy on network failure, HTTP 4xx/5xx, or invalid schema.
- Setting `enabled: false` or `kill_switch: true` in the remote config disables enforcement across connected instances on the next poll.
