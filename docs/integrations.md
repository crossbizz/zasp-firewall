# Integrations

`zasp-firewall` hooks web frameworks, database drivers, OS sinks, LLM SDKs, and MCP transports automatically after `protect()` (Python) or `--import @zasp/firewall/register` (Node.js).

Every third-party hook checks the installed package version against a compatibility table before patching. If an installed version is outside the tested range, the agent logs a warning, leaves that package unhooked, and keeps the rest of the application running.

## Python web frameworks

Call `zasp_firewall.protect()` before importing your framework, or run under `zasp-firewall run -- <cmd>`.

### FastAPI (`>=0.100.0,<1.0.0`)

Auto-hooked when `FastAPI()` is instantiated. Installs `ZaspASGIFirewallMiddleware` and registers a `FirewallBlockedError` exception handler that returns HTTP `403` (or `429` for rate limits).

```python
import zasp_firewall

zasp_firewall.protect()

from fastapi import FastAPI

app = FastAPI()
```

If you need manual ASGI wiring without auto-hooking:

```python
from zasp_firewall import ZaspASGIFirewallMiddleware

app.add_middleware(ZaspASGIFirewallMiddleware)
```

### Flask (`>=2.0.0,<4.0.0`)

Auto-hooked via `Flask.wsgi_app` and Flask's exception handlers so `FirewallBlockedError` returns JSON `403`/`429` instead of being converted to `500`.

```python
import zasp_firewall

zasp_firewall.protect()

from flask import Flask

app = Flask(__name__)
```

### Django (`>=4.2.0,<7.0.0`)

Auto-hooked on `django.core.handlers.base.BaseHandler` for both sync (`get_response`) and async (`get_response_async`) views. Call `zasp_firewall.protect()` at the top of `wsgi.py`, `asgi.py`, or `manage.py`, or launch via `zasp-firewall run -- python manage.py runserver`.

## Node.js web frameworks

Prefer preloading before any framework imports:

```bash
node --import @zasp/firewall/register app.mjs
```

### Express (`>=4.17.0,<6.0.0`)

Auto-hooked on `express.application.handle`, `express.json`, and `express.urlencoded` (including raw-body prototype pollution inspection before JSON parsing). The firewall attaches its 4-argument error middleware before user/APM error handlers so blocked requests return `403`/`429` cleanly.

Manual middleware helpers are also exported if needed:

```js
import { zaspExpressMiddleware, zaspExpressErrorMiddleware } from "@zasp/firewall";

app.use(zaspExpressMiddleware());
// ... routes ...
app.use(zaspExpressErrorMiddleware());
```

### Fastify (`>=4.0.0,<6.0.0`)

Auto-hooked via both the module loader and Node's `diagnostics_channel`. Also exports `zaspFastifyPlugin` and `attachFastifyHooks(app)` for explicit registration.

### Next.js (`>=14.0.0,<17.0.0`)

Next.js bundles server chunks with Webpack, which can bypass runtime module hooks unless database drivers and AI SDKs stay external. Use the `@zasp/firewall/next` subpath in three places:

1. Wrap `next.config.mjs` with `withZaspFirewall()` to keep hooked packages external and emit `.next/zasp-next-manifest.json`:

   ```js
   import { withZaspFirewall } from "@zasp/firewall/next";

   export default withZaspFirewall({
     // your existing Next.js config
   });
   ```

2. Initialize in `instrumentation.ts` (runs on the Node.js runtime; no-op on Edge):

   ```ts
   export async function register() {
     if (process.env.NEXT_RUNTIME === "nodejs") {
       const { registerZaspNext } = await import("@zasp/firewall/next");
       registerZaspNext();
     }
   }
   ```

3. Wrap App Router route handlers with `withZaspRoute` or Pages Router API routes with `withZaspPagesApi`:

   ```ts
   // app/api/orders/route.ts
   import { withZaspRoute } from "@zasp/firewall/next";

   export const GET = withZaspRoute(
     async (request: Request) => {
       // ... handler code ...
       return Response.json({ ok: true });
     },
     { route: "/api/orders" },
   );
   ```

   ```ts
   // pages/api/legacy-orders.ts
   import { withZaspPagesApi } from "@zasp/firewall/next";

   export default withZaspPagesApi(
     async (req, res) => {
       res.status(200).json({ ok: true });
     },
     { route: "/api/legacy-orders" },
   );
   ```

If a `.next` build is detected without `withZaspFirewall()`, both `registerZaspNext()` and `npx zasp-firewall doctor` report a bundler bypass warning listing the bundled packages.

## Database drivers and ORMs

### Python drivers

| Package | Category | Supported versions |
| --- | --- | --- |
| `sqlite3` | SQL (`sqlite`) | Python 3.10-3.13 stdlib |
| `psycopg2` / `psycopg2-binary` | SQL (`postgres`) | `>=2.8.0,<3.0.0` |
| `psycopg` / `psycopg-binary` | SQL (`postgres`) | `>=3.1.0,<4.0.0` |
| `asyncpg` | SQL (`postgres`) | `>=0.27.0,<1.0.0` |
| `PyMySQL` | SQL (`mysql`) | `>=1.0.0,<2.0.0` |
| `pymongo` | NoSQL | `>=4.0.0,<5.0.0` |
| `motor` | NoSQL | `>=3.0.0,<4.0.0` |

### Node.js drivers and Prisma

| Package | Category | Supported versions |
| --- | --- | --- |
| `pg` | SQL (`postgres`) | `>=8.0.0,<9.0.0` |
| `mysql2` | SQL (`mysql`) | `>=3.0.0,<4.0.0` |
| `better-sqlite3` | SQL (`sqlite`) | `>=9.0.0,<14.0.0` |
| `mongodb` | NoSQL | `>=5.0.0,<8.0.0` |
| `@prisma/client` | SQL (raw + adapters) | `>=5.0.0,<8.0.0` |

Prisma hooking covers `$queryRaw`, `$executeRaw`, `$queryRawUnsafe`, `$executeRawUnsafe`, `$extends()` clients, and SQL driver adapters such as `@prisma/adapter-better-sqlite3` and `@prisma/adapter-pg`. Calls made inside a Prisma raw method suppress duplicate checks on the underlying driver.

### OS and network sinks

- **Python**: `subprocess`, `os` exec/system functions, `builtins.open`, `io.open`, `os.open`, `pathlib.Path`, `socket.getaddrinfo`, TCP `socket.connect`, and HTTP redirects (`urllib`/`http.client`).
- **Node.js**: `child_process`, `fs`, `dns`, `net`, and global `fetch`.

## LLM SDKs, LangChain, and MCP

All LLM hooks scan prompts (`input`), tool/retrieved outputs (`tool_result`), and responses (`output`, including cross-chunk streaming redaction).

| Provider / Framework | Python package & versions | Node.js package & versions | Covered operations |
| --- | --- | --- | --- |
| OpenAI | `openai` (`>=1.0.0,<5.0.0`) | `openai` (`>=4.0.0,<9.0.0`) | Chat Completions, Responses API, sync/async/streaming |
| Anthropic | `anthropic` (`>=0.20.0,<4.0.0`) | `@anthropic-ai/sdk` (`>=0.20.0,<3.0.0`) | Messages API, streaming, `tool_result` / `document` blocks |
| AWS Bedrock | `botocore` (`>=1.34.0,<2.0.0`) | `@aws-sdk/client-bedrock-runtime` (`>=3.500.0,<4.0.0`) | `Converse`, `ConverseStream`, `InvokeModel`, `InvokeModelWithResponseStream` |
| Google GenAI | `google-genai` (`>=0.1.0,<5.0.0`) | `@google/genai` (`>=0.1.0,<5.0.0`) | `generate_content` / `generateContent` and streaming |
| Mistral | `mistralai` (`>=1.0.0,<5.0.0`) | `@mistralai/mistralai` (`>=1.0.0,<6.0.0`) | Chat completions and streaming |
| LangChain | `langchain-core` (`>=0.1.0,<3.0.0`) | `@langchain/core` (`>=0.1.0,<3.0.0`) | `BaseTool` / `StructuredTool` / `DynamicTool` authorization and input/output scan |
| MCP client & server | `mcp` (`>=1.0.0,<4.0.0`) | `@modelcontextprotocol/sdk` (`>=1.0.0,<3.0.0`) | stdio, Streamable HTTP, SSE; `list_tools` filtering; `call_tool` governance |

## APM coexistence (OpenTelemetry and Sentry)

`zasp-firewall` is tested alongside OpenTelemetry and Sentry in both initialization orders (APM first and firewall first):

- Distributed traces and database spans continue recording normally.
- Intentional `FirewallBlockedError` exceptions are caught by firewall middleware before reaching Sentry or user 500 handlers, so blocked attacks do not inflate application error alerts.
- Non-firewall application exceptions still propagate to Sentry and OpenTelemetry unchanged.

## C ABI and Java 22+ FFM

Other languages can embed `zasp-core` directly via the C ABI in `crates/zasp-ffi`:

- Header: `crates/zasp-ffi/include/zasp_firewall.h`
- Core entrypoints: `zasp_engine_new`, `zasp_engine_apply_policy_toml`, `zasp_engine_apply_remote_config_json`, `zasp_engine_check_sql`, `zasp_engine_check_shell`, `zasp_engine_check_path`, `zasp_engine_check_ssrf`, `zasp_engine_scan_guardrails`, `zasp_engine_check_mcp_call`, `zasp_string_free`, `zasp_engine_free`.

For Java 22+, `packages/java` provides a zero-dependency Foreign Function & Memory (FFM) wrapper (`io.zasp.firewall.ZaspFirewall`):

```java
import io.zasp.firewall.ZaspFirewall;
import java.util.List;

try (ZaspFirewall fw = ZaspFirewall.create()) {
    fw.enforceSql("postgres", sql, List.of(userInput));
}
```

Run with `--enable-native-access=ALL-UNNAMED` and `-Dzasp.ffi.library.path=/path/to/libzasp_ffi.{so,dylib,dll}`. If the native library cannot be loaded, `ZaspFirewall.create()` returns an inert fail-open instance (`isActive() == false`).
