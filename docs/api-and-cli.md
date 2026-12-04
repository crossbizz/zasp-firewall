# API and CLI Reference

The public programming surface has 6 core items (plus `shutdown()` for graceful background flush).

## Public API

| Python (`zasp_firewall`) | Node.js (`@zasp/firewall`) | Purpose |
| --- | --- | --- |
| `protect()` | `protect()` (or `--import @zasp/firewall/register`) | Install hooks, start policy watcher and optional reporter. Safe to call multiple times. |
| `set_user(user_id, role=None)` | `setUser(id, role?)` | Attach authenticated user and role to the current request context; immediately enforces `ingress.blocked_user` and user-keyed rate limits. |
| `set_agent(agent_id)` | `setAgent(id)` | Attach an AI agent ID to the current request context (can also be passed via the `X-Zasp-Agent-Id` HTTP header). |
| `set_tenant(tenant_id)` | `setTenant(id)` | Attach the tenant ID to the current request context for SQL AST `tenant_idor` checks. |
| `on_block(handler)` | `onBlock(handler)` | Customize the HTTP status, JSON body, or headers returned when a request is blocked. Pass `None` / `undefined` to restore defaults. |
| `FirewallBlockedError` | `FirewallBlockedError` | Exception raised at a blocked sink and translated by middleware into HTTP `403` or `429`. |
| `shutdown(timeout_ms=500.0)` | `await shutdown(timeoutMs = 500)` | Stop watchers and flush pending event batches within `timeout_ms`. |

### Attaching request identity

Call `set_user`, `set_agent`, and `set_tenant` inside your auth middleware or route handler:

```python
import zasp_firewall

@app.get("/orders")
def list_orders(user_id: str, tenant_id: str):
    zasp_firewall.set_user(user_id, role="viewer")
    zasp_firewall.set_tenant(tenant_id)
    zasp_firewall.set_agent("support-bot")
    ...
```

```js
import { setUser, setTenant, setAgent } from "@zasp/firewall";

app.get("/orders", (req, res) => {
  setUser(req.user.id, req.user.role);
  setTenant(req.user.tenantId);
  setAgent("support-bot");
  // ...
});
```

### Customizing blocked responses (`on_block` / `onBlock`)

The callback receives request metadata (`request_id`, `route`, `method` in Python; `requestId`, `route`, `method` in Node.js). Rule IDs are omitted intentionally so responses never leak detection internals.

Python accepts either a body dict, a structured dict (`{"status", "body", "headers"}`), or a `(status, body[, headers])` tuple:

```python
import zasp_firewall

zasp_firewall.on_block(
    lambda info: {
        "status": 403,
        "body": {
            "error": "access_denied",
            "reference": info["request_id"],
        },
        "headers": {"X-Request-Id": info["request_id"]},
    }
)
```

Node.js accepts either a plain body object or a structured `{ status, body, headers }` object:

```js
import { onBlock } from "@zasp/firewall";

onBlock(({ requestId }) => ({
  status: 403,
  body: { error: "access_denied", reference: requestId },
  headers: { "X-Request-Id": requestId },
}));
```

If your `on_block` / `onBlock` callback raises an exception, the firewall falls back to the default `403`/`429` response.

### `FirewallBlockedError` attributes

When catching `FirewallBlockedError` directly (for example in a background script or CLI without web middleware):

- **Python**: `err.rule_id`, `err.request_id`, `err.status_code` (`403` or `429`), `err.retry_after` (`int | None`)
- **Node.js**: `err.ruleId`, `err.requestId`, `err.statusCode` (`403` or `429`), `err.retryAfter` (`number | undefined`)

## Default HTTP responses

When middleware catches `FirewallBlockedError`, it returns JSON without exposing rule IDs or payloads:

- **Blocked attack (`403 Forbidden`)**:

  ```json
  {"error": "request_blocked", "request_id": "req_0195a3c4..."}
  ```

- **Rate limit exceeded (`429 Too Many Requests`, with `Retry-After` header)**:

  ```json
  {"error": "rate_limited", "request_id": "req_0195a3c4..."}
  ```

## Log formats

Startup emits one summary line showing version, mode, active hooks, and reporting destination (hostname only, never tokens):

```text
zasp-firewall 0.1.0 active · mode=block · hooks: sqlite3, subprocess, os, file_open, socket, dns, fastapi · zasp: not configured (findings in this log)
```

Detections emit one line containing the action (`BLOCKED`, `MONITORED`, or `REDACTED`), rule ID, route, correlated input source, application callsite (`file:line`), request ID, and optional agent ID:

```text
zasp-firewall BLOCKED sql_injection · GET /users · input query.name · app.py:21 · req_4f8c9a12b3d0
```

Raw SQL queries, prompts, request bodies, and `ZASP_TOKEN` values never appear in logs.

## CLI reference

### `zasp-firewall doctor`

Inspects runtime versions, compatible and incompatible installed packages, local policy file validation, Next.js bundler externalization (Node.js), and optional Zasp platform connectivity. Exits `0` when all checks pass, `1` when action is needed.

```bash
# Python
zasp-firewall doctor [--policy /path/to/zasp-firewall.toml] [--cwd /path/to/app]

# Node.js
npx zasp-firewall doctor [--policy /path/to/zasp-firewall.toml] [--cwd /path/to/app]
```

Example standalone output:

```text
zasp-firewall doctor · python 3.12.8 · agent 0.1.0 · core 0.1.0
hooked: sqlite3@3.12.8, subprocess@3.12.8, os@3.12.8, file_open@3.12.8, socket@3.12.8, dns@3.12.8, fastapi@0.115.0
unsupported: none
policy: zasp-firewall.toml valid (mode=block)
zasp: not configured (standalone mode, 0 outbound connections)
All good
```

Common failure diagnostics and fixes:

| Doctor message | Fix |
| --- | --- |
| `unsupported: <pkg>@<ver> (supported <range>)` | Upgrade or pin `<pkg>` into the supported semver range. |
| `policy: missing (<path>)` | Create the policy file at `<path>` or unset `ZASP_FIREWALL_POLICY_FILE`. |
| `policy: invalid (<file>: <detail>)` | Fix the TOML syntax or unknown section/key named in `<detail>`. |
| `next.js: bundler bypass detected (...)` | Wrap `next.config.mjs` with `withZaspFirewall()` from `@zasp/firewall/next` and rebuild. |
| `zasp: misconfigured (ZASP_TOKEN set without ZASP_URL)` | Set both `ZASP_URL` and `ZASP_TOKEN`, or unset both for standalone mode. |
| `zasp: <host> · authentication failed (HTTP 401)` | Verify `ZASP_TOKEN` against your Zasp workspace. |
| `zasp: <host> · unreachable (...)` | Check network egress and `ZASP_URL` reachability from this host. |

### `zasp-firewall run` (Python)

Runs any Python command with `zasp_firewall.protect()` automatically invoked via a `sitecustomize.py` bootstrap (`PYTHONPATH` prepend + `ZASP_FIREWALL_AUTO_PROTECT=1`), requiring no source edits:

```bash
zasp-firewall run -- uvicorn app:app --host 0.0.0.0 --port 8000
zasp-firewall run -- gunicorn -w 4 app:app
zasp-firewall run -- python manage.py runserver
```

For Node.js, use Node's built-in preload flag instead:

```bash
node --import @zasp/firewall/register app.mjs
```
