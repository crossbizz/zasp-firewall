# Zasp Firewall in practice

## Direct SQL injection rule check (Check 17)

The SQL injection rule fired in a direct local check against ZASP's Python SQLite sink boundary (`sqlite3` / `connection.execute`, `dialect="sqlite"`). The same fixed, harmless SQL candidate (`SELECT 1 /* audit fixture */`) carried a comment token (`/* audit fixture */`) tagged as request input (`body.sample`). Switching only `sql_injection` across three modes on that exact fixture produced three distinct outcomes:

- **Rule `off`**: returned `allow` and queued **0** detection events.
- **`monitor` mode**: returned `monitor` and queued **1** `sql_injection` event whose request ID matched the synthetic request (with raw SQL evidence omitted).
- **`block` mode**: raised a local `FirewallBlockedError` with status `403` and queued **1** `block` event matching the synthetic request ID.

The check ended at the firewall boundary and opened **0 database connections** (executing **0 SQL statements**). With `block` mode still active, two control calls on the same check both returned `allow` with **0** events: the same SQL string paired with an uncorrelated input (`"unrelated label"`), and a parameter placeholder (`SELECT ?`) paired with the comment token.

![Direct SQL injection check across off, monitor, and block modes](assets/in-practice/sqli-three-modes.svg)

Keep this result distinct from two other database checks covered below:

- **Check 06 (Parameterized lookup)** exercises a live FastAPI + SQLite lookup (`GET /users?name=O'Reilly`) using bound parameters; both unprotected and protected processes returned HTTP `200`, one matching row, and one SQLite statement.
- **Check 15 (Tenant-scoped report)** exercises a separate opt-in AST rule (`tenant_idor`) that verifies a tenant predicate against the active `set_tenant` context rather than SQL syntax breakout.

Guidance: [OWASP SQL Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html#parameterized-queries) · Rule details: [`sql_injection`](protection-rules.md#sql-injection-sql_injection)

---

## Scope, pinned build, and test fixtures

All 17 observations on this page are scoped to **Zasp Firewall `0.1.0`** built from pinned commit [`1fd75dc22f6060fb9b959b0adbf56c5109279281`](https://github.com/crossbizz/zasp-firewall/tree/1fd75dc22f6060fb9b959b0adbf56c5109279281), tested on December 4, 2026 with **Python `3.13.9`**, **Node.js `22.23.1`**, and **Cargo `1.92.0`** on Apple Silicon macOS.

- **Synthetic fixtures and sanitized output**: Every test ran offline with no Zasp token or external API calls, using in-memory SQLite, in-process ASGI/FastAPI clients, loopback HTTP stubs (`127.0.0.1`), local stdio MCP peers, temporary files, RFC 5737 documentation IPs (`203.0.113.0/24`, `198.51.100.0/24`), synthetic `example.test` addresses, a fictional phone number, an AWS documentation example key ID, and application-local `zasp-firewall.toml` policies.
- **Baseline methodology**: For Checks 01–13, 15, and 16, the baseline repeated the fixture operation without installing ZASP hooks. Check 17 toggled the `sql_injection` rule itself (`off`, `monitor`, `block`). Check 14 injected a synthetic check exception only in the protected run where the filesystem hook exists.
- **Packaging note**: On the test date, public registry lookups for `zasp-firewall` (PyPI) and `@zasp/firewall` (npm) returned `404`, so both packages were built from the pinned source revision (`0.1.0`). The Python FastAPI `0.165.1` environment pinned `opentelemetry-api==1.45.0` after reproducing a `get_logger()` error under `1.46.0` on a plain FastAPI app.
- **How to read external references**: OWASP links provide first-party defensive guidance for each control class. External incident reports cited in context notes illustrate real-world failure modes and are not claims about untested production environments.

![At-a-glance scorecard of all 17 local comparisons on Zasp Firewall 0.1.0](assets/in-practice/scorecard-17-checks.svg)

---

## Where Zasp Firewall intervenes vs. what stays in your application

ZASP runs inside the application process. Its Python or Node.js hooks intercept supported boundaries—framework ingress middleware, database drivers, outbound `fetch`/sockets, subprocesses, filesystem calls, LLM SDKs, and MCP clients and servers—and ask `zasp-core` (pure Rust, zero I/O, zero threads) whether to allow, monitor, redact, or block. Classic sink rules correlate captured request inputs with sink arguments so ordinary application code continues unaffected. See [How it works](../README.md#how-it-works).

![Where Zasp Firewall intervenes vs. what stays in your application](assets/in-practice/request-path-boundaries.svg)

> [!WARNING]
> **Two material limitations observed in testing**
>
> 1. **MCP registry policy acted after peers started (Check 10)**: All three stdio MCP peers—approved, unregistered, and explicitly blocked—launched and completed the MCP handshake before ZASP restricted `tools/list` (`2, 0, 0`) and `tools/call` (`1, 0, 0`). Your application still owns which stdio binaries it spawns.
> 2. **A file read proceeded when the filesystem check failed (Check 14)**: Under an injected hook exception with `path_traversal = "block"`, the Node.js `readFileSync` call failed open and returned the fixture bytes while ZASP recorded `1` internal error. Fail-open protects availability, so you must monitor `internal_errors` and hook health as a security signal.

![Two material limitations observed in testing: Check 10 and Check 14](assets/in-practice/limitations-and-tradeoffs.svg)

---

## 1. At the database boundary (Checks 17, 06, 15)

Related references: [Classic runtime rules (`sql_injection`)](protection-rules.md#sql-injection-sql_injection) · [Multi-tenant SQL IDOR (`tenant_idor`)](protection-rules.md#multi-tenant-sql-idor-tenant_idor)

| Check | Without ZASP enforcement | With ZASP enforcement | Why it matters & OWASP guidance |
| --- | --- | --- | --- |
| **17. SQL injection rule** | Rule `off`. The fixed SQL candidate (`SELECT 1 /* audit fixture */`) with request-tagged comment returned `allow` and emitted `0` detection events (`0` DB connections). | `monitor` logged `sql_injection`; `block` raised local `FirewallBlockedError` (`403`) and logged `block`. Both events matched their request IDs and omitted raw evidence. Uncorrelated comment and `SELECT ?` placeholder controls stayed `allow` in `block` mode (`0` DB connections). | Confirms the detector reacts when request input alters SQL structure without blocking uncorrelated text or placeholders. Bound parameters remain the primary SQLi defense. [OWASP SQL Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html#parameterized-queries) |
| **06. Parameterized lookup** | Fresh FastAPI + SQLite process sent `GET /users?name=O'Reilly` using `WHERE name = ?`; returned HTTP `200`, row `[[2, "O'Reilly"]]`, and `1` SQLite statement. | Identical HTTP `200`, row `[[2, "O'Reilly"]]`, and `1` SQLite statement with FastAPI and SQLite hooks active. | An apostrophe in bound data is ordinary input, not SQL syntax. Confirms ZASP preserves parameterized queries without false positives. *Context*: [WordPress SQLi advisory](https://github.com/WordPress/wordpress-develop/security/advisories/GHSA-xc9c-4hg4-h4jg). [OWASP Query Parameterization](https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html) |
| **15. Tenant-scoped report** | SQLite ran both an unscoped report (`SELECT COUNT(*) FROM invoice_fixture`) and a tenant-scoped report (`WHERE tenant_id = ?`). Each ran `1` statement and counted the single synthetic row (`1`). | Opt-in `tenant_idor` (`mode = "block"`) raised `FirewallBlockedError` (`tenant_idor`, matching request ID) on the unscoped report before SQLite saw a statement (`0` statements traced). The bound tenant-scoped query ran once (`1` statement) and returned `1`. | Adds SQL AST verification of a tenant predicate against the active `set_tenant` identity. The application still owns tenant authentication and object-level authorization. *Context*: [ZITADEL cross-org advisory](https://github.com/zitadel/zitadel/security/advisories/GHSA-wr6r-59xg-4pj2). [OWASP API1 Broken Object Level Authorization](https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization/#how-to-prevent) |

---

## 2. At the model boundary: AI and LLM guardrails (Checks 03, 07, 08, 09)

Related references: [AI guardrails](protection-rules.md#ai-guardrails) · [Cross-chunk streaming redaction](protection-rules.md#cross-chunk-streaming-redaction)

```mermaid
flowchart TD
  App["Application / OpenAI SDK"] --> Guard{"ZASP LLM Hook (zasp-core)"}
  Guard -->|"Check 07: AWS sample key ID"| Block["Local 403 FirewallBlockedError<br/>0 HTTP POSTs sent to stub"]
  Guard -->|"Checks 03 & 09: Prompt / JSON tool output"| RedactOut["Mask to [REDACTED:rule]<br/>keep call_id & caller object intact"]
  RedactOut --> Stub["Model Provider / Local Stub"]
  Stub -->|"Checks 03 & 08: Reply & 3-chunk SSE phone"| RedactIn["Reply Hook / StreamScanner<br/>Mask to [REDACTED:pii.*]"]
  RedactIn --> AppOut["App receives masked text + normal stop event"]
```

| Check | Without ZASP enforcement | With ZASP enforcement | Why it matters & OWASP guidance |
| --- | --- | --- | --- |
| **03. OpenAI request and reply** | Loopback Chat Completions stub received the raw synthetic email and synthetic API key; the app received the raw synthetic email in the reply. | Stub received `[REDACTED:pii.email]` and `[REDACTED:secret.generic_api_key]`; app received `[REDACTED:pii.email]`. Clean prompt and reply passed verbatim. | Bidirectional masking at the SDK boundary limits disclosure of policy-recognized PII and generic key patterns on both egress and ingress. [OWASP LLM02 Sensitive Information Disclosure](https://genai.owasp.org/llm2026/llm022026-sensitive-information-disclosure/) |
| **07. Sample AWS key ID** | `1` HTTP `POST /v1/chat/completions` delivered the AWS documentation example key ID to the local stub and received a normal reply. | `secret.aws_access_key` raised a local `FirewallBlockedError` (`403`) before any network call (`0` HTTP requests reached the stub). A clean prompt on the same client succeeded (`1` POST). | Pre-transport blocking keeps recognized high-risk credentials inside the process rather than reaching an external provider. *Context*: [Notion third-party AI vendor advisory](https://www.notion.com/security/advisories/security-incident-involving-a-third-party-ai-vendor). [OWASP Secrets Management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html) |
| **08. Streamed phone number** | App received the full fictional phone number split across three SSE text deltas (`202-`, `555-`, `0142`). | Stub emitted the same SSE frames; app received `[REDACTED:pii.phone]`, intact surrounding text, and a normal `stop` event. Clean streamed text matched verbatim with shifted chunk boundaries. | Identifiers frequently span SSE chunks; consumers should rely on assembled text and finish semantics rather than raw delta splits. *Context*: [Cloudflare cache exposure report](https://blog.cloudflare.com/kv-cache-exposure-remediation/). [OWASP LLM02 Sensitive Information Disclosure](https://genai.owasp.org/llm2026/llm022026-sensitive-information-disclosure/) |
| **09. Structured tool output** | OpenAI Responses API stub received the synthetic email verbatim inside a JSON `function_call_output` payload. | Email field arrived masked as `[REDACTED:pii.email]`. Sibling JSON fields, user text, tool name, `call_id`, and the caller's original in-memory object remained unchanged. | Tool results are a distinct model egress path from user prompts and require the same data masking. [OWASP LLM02 Sensitive Information Disclosure](https://genai.owasp.org/llm2026/llm022026-sensitive-information-disclosure/) |

---

## 3. At the agentic and MCP boundary (Checks 04, 10, 11, 12)

Related references: [MCP governance](protection-rules.md#mcp-governance) · [Tool risk classification](protection-rules.md#tool-risk-classification)

![MCP client and server enforcement paths across Checks 04, 10, 11, and 12](assets/in-practice/mcp-enforcement-flow.svg)

| Check | Without ZASP enforcement | With ZASP enforcement | Why it matters & OWASP guidance |
| --- | --- | --- | --- |
| **04. MCP client roles** | `guest` and `librarian` both saw `read_title` in `tools/list` and ran the tool once (`1` server execution each). | `guest` saw `0` tools, received `isError=True` with the matching request ID on `tools/call`, and recorded `0` server executions (`mcp.tool_role_denied`). `librarian` saw `read_title`, ran it once, and received `"The Paper Observatory"` (`1` execution). | Role policy gates both tool discovery and invocation on the client SDK boundary. Role identity came from the fixture; apps must authenticate callers first. [OWASP MCP Authentication and Authorization](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html#6-authentication-authorization-transport-security) |
| **10. MCP server registry** | All three stdio peers (approved, unregistered, blocked) started, completed the handshake, listed `2` tools each (`2, 2, 2`), and ran `1` handler each (`1, 1, 1`). | **Limitation**: All three peers still started and completed the handshake (`startup` logged for all three). After startup, listed tools were `2, 0, 0` and handler runs were `1, 0, 0` for approved, unregistered, and blocked peers; ZASP logged `mcp.server_unapproved` and `mcp.server_blocked`. | Tested registry policy governs tool discovery and invocation *after* process startup. The application still owns which local stdio processes it spawns. [OWASP MCP9 Shadow MCP Servers](https://owasp.org/projects/mcp-top-10?tab=top10#mcp9-2025-shadow-mcp-servers) |
| **11. MCP risk ceiling** | `observer` and `editor` both matched `allow_tools = ["*"]` and updated the display (`2` writes recorded by the server). | `observer` (`max_risk = "read"`) still read the display, while `update_display` was hidden from `tools/list`, denied with `isError=True` and `mcp.tool_risk_denied`, and triggered `0` writes. `editor` (`max_risk = "write"`) performed the update (`1` write total). | A risk ceiling keeps wildcard tool grants bounded to a role's maximum allowed risk tier. [OWASP MCP Least Privilege](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html#1-principle-of-least-privilege) |
| **12. MCP server authorization** | Two identical JSON-RPC `POST /mcp` calls over stateless Streamable HTTP returned HTTP `200` and ran the handler once each. | Both responses stayed HTTP `200`. The unconfigured role received `isError=True` and `0` handler runs (`mcp.tool_role_denied` at `server.call_tool`). The `editor` role received `isError=False` and `1` handler run. | Over MCP HTTP, evaluate `isError` and handler execution counts rather than HTTP status alone. The server app still authenticates callers before attaching actor context. [OWASP MCP Authentication and Authorization](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html#6-authentication-authorization-transport-security) |

---

## 4. Requests, outbound network, subprocesses, policy reload, and failures (Checks 01, 02, 05, 13, 14, 16)

Related references: [SSRF (`ssrf`)](protection-rules.md#ssrf-ssrf) · [Shell injection (`shell_injection`)](protection-rules.md#shell-injection-shell_injection) · [Path traversal (`path_traversal`)](protection-rules.md#path-traversal-path_traversal) · [Ingress controls and attack waves](protection-rules.md#ingress-controls-and-attack-waves) · [Policy live reload](configuration.md#policy-loading-and-live-reload)

```mermaid
flowchart TD
  R1["1. mode = block -> HTTP 403 (0 runs)<br/>JSONL: block + matching req_id"] --> R2["2. Edit to monitor -> HTTP 200 (1 run)<br/>JSONL: monitor"]
  R2 --> R3["3. Invalid TOML edit -> rejected<br/>Keeps monitor active -> HTTP 200 (2 runs)"]
  R3 --> R4["4. Edit to block -> HTTP 403 (still 2 runs)<br/>JSONL: block + req_id, body marker absent"]
```

| Check | Without ZASP enforcement | With ZASP enforcement | Why it matters & OWASP guidance |
| --- | --- | --- | --- |
| **01. FastAPI ingress and quota** | Blocked-CIDR peer reached `POST /preview` and got `200`; three same-peer calls all returned `200` (`3` handler runs). | CIDR peer (`203.0.113.17` in `203.0.113.0/24`) got `403` with a request ID and `0` handler runs. Allowed peer (`198.51.100.10`) got `200, 200, 429` with `Retry-After` and `2` handler runs. A second peer (`198.51.100.11`) still got `200` on `POST /preview`, and the limited peer still got `200` on `GET /health`. | Stops configured peers before application work runs and scopes per-route quotas without starving unrelated routes or clients. [OWASP API4 Unrestricted Resource Consumption](https://api-security.owasp.org/editions/2023/en/0xa4-unrestricted-resource-consumption/#how-to-prevent) |
| **02. Node loopback fetch** | Both the request-supplied loopback URL and the app-owned health-check URL returned `200`; listener counted `2` TCP connections and `2` `GET /health` calls. | Request-tagged URL raised `FirewallBlockedError` (`ssrf`, matching request ID) before any socket connected (`0` TCP connections). App-owned health check to the same URL returned `200`, accounting for the listener's only TCP connection (`1`) and `GET /health` (`1`). | Input correlation blocks request-controlled internal destinations before connect time while letting app-owned loopback health checks pass. (Fixture used a literal loopback URL and explicit request context.) [OWASP API7 Server-Side Request Forgery](https://api-security.owasp.org/editions/2023/en/0xa7-server-side-request-forgery/#how-to-prevent) |
| **05. Policy reload and JSONL** | All four `POST /preview` requests returned `200`; local TOML edits had no effect and no ZASP audit file was written. | One running FastAPI app returned `403, 200, 200, 403` (`2` handler runs) across `block -> monitor -> invalid edit -> block`. Invalid edit left `monitor` active. JSONL logged `block, monitor, monitor, block`, matched both blocked request IDs, and omitted the synthetic request body marker. | Bad configuration edits keep the last valid policy active instead of dropping rules, and metadata-only audit records correlate denials by request ID without storing request bodies. [OWASP Security Misconfiguration](https://top10.owasp.org/2025/A02_2025-Security_Misconfiguration/) · [OWASP Security Logging and Alerting Failures](https://top10.owasp.org/2025/A09_2025-Security_Logging_and_Alerting_Failures/) |
| **13. Subprocess argument handling** | Both fixed-child `execFileSync(..., { shell: false })` calls received catalog labels with punctuation and a flag-like value after `--` unchanged as one argument. | Identical child outputs; ZASP recorded `2` shell checks and `0` blocks in `block` mode. | A fixed executable, explicit argument array, `--` separator, and `shell: false` preserve argument boundaries; confirms ZASP stays compatible with safe subprocess execution. [OWASP OS Command Injection Defense](https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html#primary-defenses) |
| **14. File-hook fault** | Three ordinary `readFileSync` calls returned identical local fixture bytes. | **Limitation**: With one injected check exception during the middle read (`path_traversal = "block"`), all three reads still returned the fixture bytes. ZASP recorded `1` internal error and `2` completed path checks, and the `fs` hook stayed active. | Illustrates the fail-open trade-off: the file read proceeded while its check failed. Monitor `internal_errors` and hook health as a security signal. *Context*: [Cloudflare Dec 2025 outage postmortem](https://blog.cloudflare.com/5-december-2025-outage/). [OWASP Mishandling of Exceptional Conditions](https://top10.owasp.org/2025/A10_2025-Mishandling_of_Exceptional_Conditions/) |
| **16. Repeated ingress denials** | All `8` local FastAPI requests returned `200` and executed the handler. | Three policy denials (`ingress.blocked_bot`) emitted `1` correlated `ingress.attack_wave` event (a fourth denial kept the wave count at `1`). During the opt-in cooldown, the same synthetic peer's ordinary `GET /health` returned `403` while another peer got `200` (`3` handler runs total). | Per-source correlation turns repeated hits into one wave event and an optional short cooldown without impacting other peers. (Measured at 8 in-process requests.) *Context*: [Cloudflare Q3 2026 DDoS report](https://blog.cloudflare.com/ddos-threat-report-2026-q3). [OWASP Bot Management and Anti-Automation](https://cheatsheetseries.owasp.org/cheatsheets/Bot_Management_and_Anti-Automation_Cheat_Sheet.html#logging-and-monitoring) |

---

## What stays in your application

Zasp Firewall adds in-process enforcement and metadata-only audit events at supported boundaries; it does not replace foundational application security controls:

- **Use bound parameters** for every SQL query and explicit argument arrays with `shell: false` for subprocesses (Checks 06, 13, 17).
- **Authenticate actors first** before calling `set_user` / `setUser` or `set_tenant` / `setTenant`, and keep object-level authorization inside the service that owns the resource (Checks 04, 12, 15).
- **Allowlist local binaries** before launching stdio MCP servers, since registry rules in the tested build governed tool use after peer startup (Check 10).
- **Alert on hook faults** (`internal_errors` and hook state in heartbeats/logs), because fail-open allows operations to proceed if a sink check fails (Check 14).

Reference guidance: [OWASP SQL Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html) · [OWASP Authorization](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html) · [Configuration reference](configuration.md) · [API and CLI reference](api-and-cli.md)
