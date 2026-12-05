# Zasp Firewall in practice

We ran 17 local before-and-after checks on **Zasp Firewall `0.1.0`** across Python and Node.js apps — showing what it stops, what it lets through safely, and where its limits are.

> Ready to test it on your app? Jump to [Try it yourself](#try-it-yourself) or the [2-minute Quickstart](quickstart.md) (no account, token, or network needed).

## Start with one proof: SQL injection in 3 modes

We ran the same SQL query containing a request-supplied comment token through Zasp Firewall's local SQLite check under three settings:

- **Rule `off`**: Allowed, `0` alerts.
- **`monitor` mode**: Allowed; logged `1` `sql_injection` alert matching the request ID (raw SQL omitted).
- **`block` mode**: Blocked locally (`403`) and logged `1` alert matching the request ID — **before opening a single database connection (`0` connections)**.

![SQL injection check across off, monitor, and block modes](assets/in-practice/sqli-three-modes.svg)

- **Normal queries stay untouched**: Even in `block` mode, an uncorrelated input and a `SELECT ?` placeholder both stayed `allow` (`0` alerts). A parameterized FastAPI + SQLite lookup for `O'Reilly` returned `200` and the same row in both runs.
- **Missing tenant filters use a separate rule**: Catching a query that omits `WHERE tenant_id = ?` is handled by an opt-in rule (`tenant_idor`), not the SQL injection detector.

## All 17 checks at a glance

All 17 checks ran offline with real framework and SDK hooks (`0` false blocks on benign controls, `2` honest limits noted below).

![At-a-glance scorecard of all 17 local checks on Zasp Firewall 0.1.0](assets/in-practice/scorecard-17-checks.svg)

---

## 1. Database safety

- **SQL injection stopped before the DB**: Blocked locally (`403`, `0` connections) on correlated syntax breakout; uncorrelated input and `SELECT ?` stayed `allow`.
- **`O'Reilly` parameterized lookup untouched**: Returned `200`, the same row, and `1` SQLite statement with hooks off and on.
- **Unscoped tenant report blocked**: Opt-in `tenant_idor` stopped a query missing `WHERE tenant_id = ?` (`0` SQL runs), while the tenant-scoped query ran normally.

<details>
<summary>See full before-and-after results & OWASP links (3 checks)</summary>

| Check | Without ZASP | With ZASP | Why it matters & OWASP guidance |
| --- | --- | --- | --- |
| **17. SQL injection rule** | Rule `off`: `SELECT 1 /* audit fixture */` with a request-tagged comment returned `allow` and queued `0` events (`0` DB connections, `0` SQL statements). | `monitor` logged `1` `sql_injection` event; `block` raised local `FirewallBlockedError` (`403`) and logged `1` `block` event (both matching request IDs, raw SQL omitted, `0` DB connections). Uncorrelated input (`"unrelated label"`) and a `SELECT ?` placeholder stayed `allow` (`0` events) in `block` mode. | Reacts only when request input alters SQL structure, leaving safe queries untouched. Bound parameters remain the primary SQLi defense. [OWASP SQL Injection Prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html#parameterized-queries) · [`sql_injection`](protection-rules.md#sql-injection-sql_injection) |
| **06. Parameterized lookup** | Fresh FastAPI + SQLite process ran `GET /users?name=O'Reilly` with `WHERE name = ?`; returned HTTP `200`, row `[[2, "O'Reilly"]]`, and `1` SQLite statement. | Identical HTTP `200`, row `[[2, "O'Reilly"]]`, and `1` SQLite statement with FastAPI and SQLite hooks active. | Apostrophes in bound parameters are normal data, not SQL syntax; confirms zero false positives on secure queries. *Context*: [WordPress SQLi advisory](https://github.com/WordPress/wordpress-develop/security/advisories/GHSA-xc9c-4hg4-h4jg). [OWASP Query Parameterization](https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html) |
| **15. Tenant-scoped report** | SQLite ran both an unscoped report (`SELECT COUNT(*) FROM invoice_fixture`) and a tenant-scoped report (`WHERE tenant_id = ?`); each ran `1` statement and counted `1` row. | Opt-in `tenant_idor` (`mode = "block"`) raised `FirewallBlockedError` (`tenant_idor`, matching request ID) on the unscoped report before SQLite saw it (`0` statements traced). The bound tenant-scoped query ran once (`1` statement) and returned `1`. | Checks the SQL AST for a tenant filter matching active `set_tenant` context; your app still owns tenant auth and object-level authorization. *Context*: [ZITADEL cross-org advisory](https://github.com/zitadel/zitadel/security/advisories/GHSA-wr6r-59xg-4pj2). [OWASP API1 Broken Object Level Authorization](https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization/#how-to-prevent) · [`tenant_idor`](protection-rules.md#multi-tenant-sql-idor-tenant_idor) |

</details>

## 2. AI and LLM guardrails

- **AWS example key blocked before leaving the app**: Local `403` with `0` HTTP requests sent; a clean prompt succeeded.
- **Emails and API keys masked both ways**: Replaced with `[REDACTED:...]` in prompts and replies; clean text passed verbatim.
- **Phone number split across 3 streaming chunks arrived masked**: Caught across SSE boundaries with intact surrounding text and a normal `stop` event.
- **JSON tool output masked in transit**: Masked an email inside `function_call_output` without altering sibling fields, `call_id`, or the caller's object.

<details>
<summary>See full before-and-after results & OWASP links (4 checks)</summary>

| Check | Without ZASP | With ZASP | Why it matters & OWASP guidance |
| --- | --- | --- | --- |
| **03. OpenAI request and reply** | Local Chat Completions stub received raw synthetic email and synthetic API key; app received raw synthetic email in the reply. | Stub received `[REDACTED:pii.email]` and `[REDACTED:secret.generic_api_key]`; app received `[REDACTED:pii.email]`. Clean prompt and reply passed verbatim. | Bidirectional SDK-boundary masking reduces exposure of policy-recognized PII and generic keys. [OWASP LLM02 Sensitive Information Disclosure](https://genai.owasp.org/llm2026/llm022026-sensitive-information-disclosure/) · [AI guardrails](protection-rules.md#ai-guardrails) |
| **07. Sample AWS key ID** | `1` HTTP `POST /v1/chat/completions` sent the AWS documentation example key ID to the stub and received a normal reply. | `secret.aws_access_key` raised local `FirewallBlockedError` (`403`) before any network call (`0` HTTP requests reached the stub). A clean prompt on the same client succeeded (`1` POST). | Pre-transport blocking keeps recognized high-risk credentials from leaving your process. *Context*: [Notion third-party AI vendor advisory](https://www.notion.com/security/advisories/security-incident-involving-a-third-party-ai-vendor). [OWASP Secrets Management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html) |
| **08. Streamed phone number** | App received the full fictional phone number split across `3` SSE text deltas (`202-`, `555-`, `0142`). | Stub emitted the same SSE frames; app received `[REDACTED:pii.phone]`, intact surrounding text, and a normal `stop` event. Clean streamed text matched verbatim (with shifted chunk boundaries). | Sensitive values often span streaming chunks; catches them across boundaries while keeping assembled text and finish signals intact. *Context*: [Cloudflare cache exposure report](https://blog.cloudflare.com/kv-cache-exposure-remediation/). [OWASP LLM02 Sensitive Information Disclosure](https://genai.owasp.org/llm2026/llm022026-sensitive-information-disclosure/) · [Streaming redaction](protection-rules.md#cross-chunk-streaming-redaction) |
| **09. Structured tool output** | OpenAI Responses API stub received the synthetic email verbatim inside a JSON `function_call_output` payload. | Email field arrived masked as `[REDACTED:pii.email]`. Sibling JSON fields, user text, tool name, `call_id`, and the caller's original in-memory object remained unchanged. | Tool results are a distinct outbound path to LLMs and get the same data masking without mutating caller objects. [OWASP LLM02 Sensitive Information Disclosure](https://genai.owasp.org/llm2026/llm022026-sensitive-information-disclosure/) |

</details>

## 3. MCP and AI agents

- **Denied roles cannot see or run tools**: `guest` saw `0` tools and ran `0` handlers (`isError=True`); `librarian` saw and ran the tool normally.
- **Risk ceilings cap wildcard allowlists**: With `allow_tools = ["*"]`, a read-only `observer` had write tools hidden and denied (`0` writes), while `editor` could write.
- **MCP HTTP server auth enforced**: Over `POST /mcp`, an unconfigured role got `isError=True` (`0` runs); `editor` succeeded (`1` run).
- **Unapproved and blocked MCP servers had tools blocked**: Listed tools fell from `2, 2, 2` to `2, 0, 0` and runs from `1, 1, 1` to `1, 0, 0` (see startup limit below).

<details>
<summary>See full before-and-after results & OWASP links (4 checks)</summary>

| Check | Without ZASP | With ZASP | Why it matters & OWASP guidance |
| --- | --- | --- | --- |
| **04. MCP client roles** | `guest` and `librarian` both saw `read_title` in `tools/list` and ran it once (`1` server execution each). | `guest` saw `0` tools, got `isError=True` with matching request ID on `tools/call`, and triggered `0` server runs (`mcp.tool_role_denied`). `librarian` saw `read_title`, ran it once, and got `"The Paper Observatory"` (`1` execution). | Gates both tool discovery and invocation by role on the client boundary; apps still authenticate callers first. [OWASP MCP Authentication and Authorization](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html#6-authentication-authorization-transport-security) · [MCP governance](protection-rules.md#mcp-governance) |
| **10. MCP server registry** | All three stdio peers (approved, unregistered, blocked) started, completed the handshake, listed `2` tools each (`2, 2, 2`), and ran `1` handler each (`1, 1, 1`). | **Limit**: All three peers still started and completed the handshake (`startup` logged for all three). After startup, listed tools were `2, 0, 0` and handler runs were `1, 0, 0` for approved, unregistered, and blocked peers; ZASP logged `mcp.server_unapproved` and `mcp.server_blocked`. | Stops unapproved and blocked servers from exposing or running tools, but acts after process startup — your app still chooses which local binaries to spawn. [OWASP MCP9 Shadow MCP Servers](https://owasp.org/projects/mcp-top-10?tab=top10#mcp9-2025-shadow-mcp-servers) |
| **11. MCP risk ceiling** | `observer` and `editor` both matched `allow_tools = ["*"]` and updated the display (`2` writes recorded by the server). | `observer` (`max_risk = "read"`) still read the display, while `update_display` was hidden from `tools/list`, denied with `isError=True` and `mcp.tool_risk_denied`, and triggered `0` writes. `editor` (`max_risk = "write"`) ran the update (`1` write total). | Keeps wildcard tool allowlists bounded to a role's maximum allowed risk tier. [OWASP MCP Least Privilege](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html#1-principle-of-least-privilege) · [Tool risk classification](protection-rules.md#tool-risk-classification) |
| **12. MCP server authorization** | Two identical JSON-RPC `POST /mcp` calls over stateless Streamable HTTP returned HTTP `200` and ran the handler once each. | Both stayed HTTP `200`. Unconfigured role got `isError=True` and `0` handler runs (`mcp.tool_role_denied` at `server.call_tool`). `editor` got `isError=False` and `1` handler run. | Over MCP HTTP, check `isError` and execution counts (not just HTTP `200`); the server app still authenticates callers before attaching actor context. [OWASP MCP Authentication and Authorization](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet.html#6-authentication-authorization-transport-security) |

</details>

## 4. Traffic, network, config reload, and fail-open behavior

- **Ingress CIDR blocks, per-route quotas, and wave holds**: Blocked CIDRs got `403` (`0` handler runs); burst calls hit `429` with `Retry-After` without starving other peers or routes; `3` bot denials collapsed into `1` wave event and a scoped cooldown.
- **Loopback SSRF stopped before connect**: Request-tagged loopback `fetch` raised `ssrf` (`0` TCP connections), while the app's own health check to the same URL returned `200`.
- **Live reload survives broken config**: One running app switched `block -> monitor -> invalid TOML -> block` (`403, 200, 200, 403`), kept `monitor` on invalid TOML, and logged metadata-only JSONL without request bodies.
- **Safe subprocesses pass; hook errors fail open**: `execFileSync(..., { shell: false })` ran with `0` blocks, and an injected file-hook fault let reads finish while logging `1` internal error (Limit 2 below).

<details>
<summary>See full before-and-after results & OWASP links (6 checks)</summary>

| Check | Without ZASP | With ZASP | Why it matters & OWASP guidance |
| --- | --- | --- | --- |
| **01. FastAPI ingress and quota** | Blocked-CIDR peer reached `POST /preview` (`200`); `3` same-peer calls all returned `200` (`3` handler runs). | Blocked CIDR peer (`203.0.113.17` in `203.0.113.0/24`) got `403` with a request ID and `0` handler runs. Allowed peer (`198.51.100.10`) got `200, 200, 429` with `Retry-After` (`2` handler runs). Another peer (`198.51.100.11`) still got `200` on `POST /preview`, and the limited peer still got `200` on `GET /health`. | Stops configured peers before app handlers run and scopes per-route quotas without affecting unrelated routes or clients. [OWASP API4 Unrestricted Resource Consumption](https://api-security.owasp.org/editions/2023/en/0xa4-unrestricted-resource-consumption/#how-to-prevent) · [Ingress controls](protection-rules.md#ingress-controls-and-attack-waves) |
| **02. Node loopback fetch** | Both the request-supplied loopback URL and the app-owned health-check URL returned `200` (`2` TCP connections, `2` `GET /health` calls). | Request-tagged URL raised `FirewallBlockedError` (`ssrf`, matching request ID) before any socket connected (`0` TCP connections). App-owned health check to the same URL returned `200` (`1` TCP connection, `1` `GET /health`). | Input correlation blocks request-controlled internal URLs before connect time while letting app-owned internal checks pass. (Tested with a literal loopback URL and explicit request context.) [OWASP API7 Server-Side Request Forgery](https://api-security.owasp.org/editions/2023/en/0xa7-server-side-request-forgery/#how-to-prevent) · [`ssrf`](protection-rules.md#ssrf-ssrf) |
| **05. Policy reload and JSONL** | All `4` `POST /preview` requests returned `200`; local TOML edits had no effect and no ZASP audit file was written. | One running FastAPI app returned `403, 200, 200, 403` (`2` handler runs) across `block -> monitor -> invalid edit -> block`. Invalid edit left `monitor` active. JSONL logged `block, monitor, monitor, block`, matched both blocked request IDs, and omitted the synthetic body marker. | Broken config edits keep the last valid policy active instead of dropping rules, and metadata-only logs correlate denials by request ID without storing request bodies. [OWASP Security Misconfiguration](https://top10.owasp.org/2025/A02_2025-Security_Misconfiguration/) · [OWASP Security Logging and Alerting Failures](https://top10.owasp.org/2025/A09_2025-Security_Logging_and_Alerting_Failures/) · [Policy live reload](configuration.md#policy-loading-and-live-reload) |
| **13. Subprocess argument handling** | Both fixed-child `execFileSync(..., { shell: false })` calls received catalog labels with punctuation and a flag-like value after `--` unchanged as one argument. | Identical child outputs; ZASP recorded `2` shell checks and `0` blocks in `block` mode. | Confirms safe subprocess calls (fixed executable, explicit argument array, `--` separator, `shell: false`) work with zero false positives. [OWASP OS Command Injection Defense](https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html#primary-defenses) · [`shell_injection`](protection-rules.md#shell-injection-shell_injection) |
| **14. File-hook fault** | `3` ordinary `readFileSync` calls returned identical local fixture bytes. | **Limit**: With `1` injected check exception during the middle read (`path_traversal = "block"`), all `3` reads still returned the fixture bytes. ZASP recorded `1` internal error and `2` completed path checks, and the `fs` hook stayed active. | Shows the fail-open trade-off: the read succeeded while its check failed. Monitor `internal_errors` and hook health as a security alert. *Context*: [Cloudflare Dec 2025 outage postmortem](https://blog.cloudflare.com/5-december-2025-outage/). [OWASP Mishandling of Exceptional Conditions](https://top10.owasp.org/2025/A10_2025-Mishandling_of_Exceptional_Conditions/) · [`path_traversal`](protection-rules.md#path-traversal-path_traversal) |
| **16. Repeated ingress denials** | All `8` local FastAPI requests returned `200` and ran the handler. | `3` policy denials (`ingress.blocked_bot`) emitted `1` correlated `ingress.attack_wave` event (a 4th denial kept the wave count at `1`). During the opt-in cooldown, the same peer's ordinary `GET /health` returned `403` while another peer got `200` (`3` handler runs total). | Turns repeated hits from one source into a single alert and an optional short cooldown without impacting other peers. (Measured across `8` in-process requests.) *Context*: [Cloudflare Q3 2026 DDoS report](https://blog.cloudflare.com/ddos-threat-report-2026-q3). [OWASP Bot Management and Anti-Automation](https://cheatsheetseries.owasp.org/cheatsheets/Bot_Management_and_Anti-Automation_Cheat_Sheet.html#logging-and-monitoring) |

</details>

---

## Where Zasp Firewall steps in — and two honest limits

Zasp Firewall runs inside your Python or Node.js process. Thin hooks check ingress, databases, network, files, LLM SDKs, and MCP using a pure-Rust engine (`zasp-core`, zero I/O, zero threads). Classic rules fire only when request input reaches a sink, so normal code keeps working. See [How it works](../README.md#how-it-works).

![Where Zasp Firewall steps in versus what stays in your application](assets/in-practice/request-path-boundaries.svg)

> [!WARNING]
> **Two honest limits to know up front**
>
> 1. **Local MCP servers still start first (Check 10)**: ZASP stopped unregistered and blocked stdio peers from listing or running tools (`0` runs), but the peers still launched and completed their startup handshake. Your app still chooses which local binaries to spawn.
> 2. **Hook errors fail open by design (Check 14)**: When we simulated an error inside the file-check hook, the file read still proceeded so the app stayed up, while ZASP logged `1` internal error. Monitor `internal_errors` in production.

---

## Try it yourself

Test Zasp Firewall on your own app in minutes with zero accounts, API keys, or risk of breaking traffic:

1. **Install and attach** — Follow the [Quickstart](quickstart.md) for Python (`pip install zasp-firewall`) or Node.js (`npm install @zasp/firewall`), or run directly from a repository checkout.
2. **Start in `monitor` mode with local logs** — See what ZASP catches without blocking requests, and verify hooks with `zasp-firewall doctor` (or `npx zasp-firewall doctor`):

   ```bash
   # Python (zero code changes)
   ZASP_FIREWALL_MODE=monitor ZASP_FIREWALL_LOG_FILE=./zasp-events.jsonl \
     zasp-firewall run -- uvicorn app:app --port 8000

   # Node.js (zero code changes)
   ZASP_FIREWALL_MODE=monitor ZASP_FIREWALL_LOG_FILE=./zasp-events.jsonl \
     node --import @zasp/firewall/register app.mjs
   ```

3. **Turn on `block` for one rule with live reload** — Save `./zasp-firewall.toml` alongside your app. Edits apply live without restarting, and bad TOML keeps the last working policy:

   ```toml
   [firewall]
   mode = "monitor"

   [rules]
   sql_injection = "block"
   ```

Prefer runnable demos first? Every example in [`examples/`](../examples/README.md) runs locally with zero API keys. See [Configuration](configuration.md), [Protection rules](protection-rules.md), and [API and CLI reference](api-and-cli.md) for full options.

### What stays in your application

- **Use parameterized SQL** ([OWASP SQLi Prevention](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)) and explicit argument arrays with `shell: false` for subprocesses.
- **Authenticate callers first** before `set_user` / `set_tenant`, and enforce object-level authorization in your service ([OWASP Authorization](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)).
- **Allowlist local binaries** before spawning stdio MCP servers.
- **Alert on `internal_errors`** and hook health, since fail-open prioritizes availability.

---

<details>
<summary>How we ran these checks (build version, environment, and fixtures)</summary>

- **Pinned build & environment**: All 17 checks ran on **Zasp Firewall `0.1.0`** built from commit [`1fd75dc22f6060fb9b959b0adbf56c5109279281`](https://github.com/crossbizz/zasp-firewall/tree/1fd75dc22f6060fb9b959b0adbf56c5109279281) on December 4, 2026 using **Python `3.13.9`**, **Node.js `22.23.1`**, and **Cargo `1.92.0`** on Apple Silicon macOS.
- **Offline, synthetic fixtures**: Every check ran offline with no Zasp token or external API calls, using in-memory SQLite, in-process ASGI/FastAPI clients, loopback HTTP stubs (`127.0.0.1`), local stdio MCP peers, temporary files, RFC 5737 documentation IPs (`203.0.113.0/24`, `198.51.100.0/24`), synthetic `example.test` addresses, a fictional phone number, an AWS documentation example key ID, and local `zasp-firewall.toml` policies.
- **Baseline methodology**: Checks 01–13, 15, and 16 repeated the fixture operation without installing ZASP hooks. Check 17 switched `sql_injection` (`off`, `monitor`, `block`) directly at ZASP's Python SQLite sink check (`sqlite3` / `connection.execute`, `dialect="sqlite"`, request input `body.sample`). Check 14 injected a synthetic check exception only in the protected run where the filesystem hook exists.
- **Packaging & dependency note**: On the test date, public registry lookups for `zasp-firewall` (PyPI) and `@zasp/firewall` (npm) returned `404`, so both packages were built from the pinned source revision (`0.1.0`). The Python FastAPI `0.165.1` environment pinned `opentelemetry-api==1.45.0` after reproducing a `get_logger()` error under `1.46.0` on a plain FastAPI app.
- **External references**: OWASP links provide first-party defensive guidance for each control class. External incident advisories cited in *Context* notes illustrate real-world failure modes and are not claims about untested production environments.

</details>
