# zasp-firewall

[![CI](https://github.com/crossbizz/zasp-firewall/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/crossbizz/zasp-firewall/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](Cargo.toml)
[![Python](https://img.shields.io/badge/python-3.10--3.13-blue.svg)](packages/python/pyproject.toml)
[![Node.js](https://img.shields.io/badge/node-18--24-green.svg)](packages/node/package.json)

`zasp-firewall` is an in-app runtime and AI firewall for Python and Node.js backed by one Rust detection core. It blocks SQL injection, shell injection, path traversal, SSRF, NoSQL injection, prototype pollution, sensitive data sent to LLMs, prompt injection, and unauthorized MCP tool calls inside your application process with no account, token, or sidecar.

## Get started in 60 seconds

### Python

Install the package (prebuilt wheels include the compiled Rust core and zero runtime dependencies):

```bash
pip install zasp-firewall
```

Call `zasp_firewall.protect()` once before importing your framework, or run without code changes via `zasp-firewall run --`:

```python
import sqlite3
import zasp_firewall

zasp_firewall.protect()

from fastapi import FastAPI

app = FastAPI()
db = sqlite3.connect(":memory:", check_same_thread=False)
db.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
db.execute("INSERT INTO users (name) VALUES ('alice')")
db.commit()


@app.get("/users")
def get_user(name: str):
    sql = f"SELECT id, name FROM users WHERE name = '{name}'"
    return {"rows": db.execute(sql).fetchall()}
```

Start the server and test a benign query against an attack:

```bash
uvicorn app:app --port 8000
# Or with zero code changes:
# zasp-firewall run -- uvicorn app:app --port 8000

# Benign query -> 200 OK
curl -i "http://127.0.0.1:8000/users?name=alice"

# SQL injection -> 403 Forbidden ({"error": "request_blocked", "request_id": "req_..."})
curl -i "http://127.0.0.1:8000/users?name=alice%27%20OR%201%3D1--"
```

### Node.js

Install the package (ships with the compiled Rust WebAssembly core and zero runtime dependencies):

```bash
npm install @zasp/firewall
```

Leave your application code untouched and preload the register hook:

```js
import express from "express";
import Database from "better-sqlite3";

const db = new Database(":memory:");
db.exec("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)");
db.exec("INSERT INTO users (name) VALUES ('alice')");

const app = express();
app.get("/users", (req, res) => {
  const name = String(req.query.name ?? "");
  res.json({ rows: db.prepare(`SELECT id, name FROM users WHERE name = '${name}'`).all() });
});
app.listen(3000);
```

```bash
node --import @zasp/firewall/register app.mjs

# Benign query -> 200 OK
curl -i "http://127.0.0.1:3000/users?name=alice"

# SQL injection -> 403 Forbidden ({"error": "request_blocked", "request_id": "req_..."})
curl -i "http://127.0.0.1:3000/users?name=alice%27%20OR%201%3D1--"
```

## What it protects

| Rule category | What it catches | Default mode | Supported runtimes |
| --- | --- | --- | --- |
| SQL injection (`sql_injection`) | Quote/token breakout, comments, stacked statements, injected clauses across Postgres, MySQL, and SQLite | `block` | Python, Node.js, C ABI, Java |
| Shell injection (`shell_injection`) | Shell metacharacters/operators in shell strings; executable control, flag injection, and `sh -c` in `argv` | `block` | Python, Node.js, C ABI, Java |
| Path traversal (`path_traversal`) | Directory escape, nested URL encodings, Unicode homoglyphs, null bytes, UNC/Windows paths | `block` | Python, Node.js, C ABI, Java |
| SSRF (`ssrf`) | Private/loopback/metadata IPs at DNS and connect time, redirects to internal hosts, non-HTTP schemes | `block` | Python, Node.js, C ABI, Java |
| NoSQL injection (`nosql_injection`) | User-controlled MongoDB operators (`$ne`, `$where`, `$lookup`, `$function`) and JS expressions | `block` | Python, Node.js |
| Prototype pollution (`prototype_pollution`) | `__proto__`, `constructor.prototype`, and `Object.prototype` keys in JSON, query, and form input | `block` | Node.js |
| AI secrets (`secret.*`) | Private keys and AWS access keys (`block`); generic API keys (`redact`) on prompts and responses | `block` / `redact` | Python, Node.js, C ABI, Java |
| AI PII (`pii.*`) | US SSN, Luhn-valid credit cards, emails, and phone numbers across full and streamed chunks | `redact` | Python, Node.js, C ABI, Java |
| Prompt injection (`injection.*`, `ml.prompt_injection`) | Instruction override, role switch, prompt extraction, jailbreak; escalates to `block` on untrusted `tool_result` | `monitor` (`block` on `tool_result`) | Python, Node.js, C ABI, Java |
| MCP governance (`mcp.*`) | Blocked/unapproved servers, denied tool risk classes, per-role allow/deny, poisoned tool descriptions | `block` | Python, Node.js, C ABI, Java |
| Ingress controls (`ingress.*`) | Blocked IP/CIDR, user IDs, scanner/bot User-Agents, per-route rate limits (`429`), attack-wave correlation | opt-in (`attack_wave`: `monitor`) | Python, Node.js |
| Tenant IDOR (`tenant_idor`) | SQL AST verification that queries on protected multi-tenant tables scope to `set_tenant`/`setTenant` | `monitor` (opt-in tables) | Python, Node.js |

## Supported stack

- **Python (3.10-3.13)**: FastAPI, Flask, Django; `sqlite3`, `psycopg2`, `psycopg`, `asyncpg`, `PyMySQL`, `pymongo`, `motor`; `subprocess`, `os`, `open`/`pathlib`, `socket`/DNS; OpenAI, Anthropic, AWS Bedrock (`botocore`/`boto3`), Google GenAI (`google-genai`), Mistral (`mistralai`), LangChain (`langchain-core`), MCP client and server (`mcp`); optional ONNX classifier (`zasp-firewall[ml]`).
- **Node.js (18-24)**: Express, Fastify, Next.js 14-16 (App Router and Pages Router via `@zasp/firewall/next`); `pg`, `mysql2`, `better-sqlite3`, `mongodb`, `@prisma/client` (raw queries and driver adapters); `child_process`, `fs`, `dns`/`net`/`fetch`; OpenAI, Anthropic, AWS Bedrock, Google GenAI, Mistral, LangChain (`@langchain/core`), MCP client and server (`@modelcontextprotocol/sdk`); optional ONNX classifier (`@zasp/firewall-ml`).
- **Native bindings**: C ABI shared library and header (`crates/zasp-ffi/include/zasp_firewall.h`) and Java 22+ Foreign Function & Memory (FFM) wrapper (`packages/java`).
- **APM coexistence**: Verified with OpenTelemetry and Sentry in either load order.

## How it works

- **Input-correlated detection in Rust**: All detection and policy logic lives in `crates/zasp-core` (no I/O, no threads, no `unsafe`). Classic sink rules trigger only when a value from the current request appears in the sink argument and alters sink structure, so parameterized queries and benign values such as `O'Reilly` pass through.
- **Fail-open hooks with circuit breakers**: Every hook catches non-block errors and enforces a per-check deadline (default 25 ms). If a hook fails repeatedly, its circuit breaker opens and isolates only that hook while the rest of the application keeps running.
- **Metadata-only privacy**: Events contain rule IDs, sink metadata, request/actor identifiers, byte counts, and SHA-256 hashes. Raw SQL queries, prompts, request bodies, and tool arguments stay inside the process, and `ZASP_TOKEN` is redacted from logs.
- **Standalone by default**: Zero outbound network connections are made unless you configure `ZASP_URL` and `ZASP_TOKEN`. Local `zasp-firewall.toml` live reload and local JSONL audit logs work offline.

## Documentation

- [Quickstart](docs/quickstart.md): 3-step Python and Node.js setup, repo checkout usage, and first blocked request.
- [Zasp Firewall in practice](docs/in-practice.md): A 2-minute walkthrough of 17 before-and-after checks across SQL, LLMs, MCP, and HTTP traffic, including honest limits and full verifiable results.
- [Configuration](docs/configuration.md): Environment variables, full `zasp-firewall.toml` reference, live reload, JSONL export, and optional remote policy polling.
- [Protection Rules](docs/protection-rules.md): Technical behavior of classic detectors, the 11 AI guardrail rules, streaming redaction, optional ONNX classifier, MCP governance, ingress controls, and tenant IDOR.
- [Integrations](docs/integrations.md): Framework hooks, Next.js setup, Prisma, database drivers, LLM SDKs, MCP, APM coexistence, C ABI, and Java FFM.
- [API and CLI Reference](docs/api-and-cli.md): The 6 public API functions, custom block responses, log formats, `zasp-firewall doctor`, and `zasp-firewall run`.

### Runnable examples

Every example under [`examples/`](examples/README.md) runs locally with zero external API keys, database servers, or Zasp accounts:

- [`examples/python-fastapi`](examples/python-fastapi/README.md): FastAPI + SQLite blocking SQLi, path traversal, and per-route rate limits while allowing `O'Reilly`.
- [`examples/node-express`](examples/node-express/README.md): Express + `better-sqlite3` with zero firewall imports blocking SQLi, prototype pollution, and rate limits.
- [`examples/python-llm-guardrails`](examples/python-llm-guardrails/README.md): Real OpenAI SDK against a local stub server showing PII/API key redaction and tool-result indirect prompt injection blocking.
- [`examples/mcp-governance`](examples/mcp-governance/README.md): Role-based MCP tool authorization (`isError=True` on deny) and `tools/list` filtering of poisoned descriptions.
- [`examples/policy-live-reload`](examples/policy-live-reload/README.md): Live `zasp-firewall.toml` policy reload without restarting, invalid edit rejection, and local JSONL audit export.

## Development

```bash
# Fast inner-loop check (under 20s)
just check

# Full verification across all 7 evaluation gates (under 2m)
just verify
```

Evaluation results are written to `evals/reports/latest.json`. See [`docs/implementation-plan.md`](docs/implementation-plan.md) and [`docs/design.md`](docs/design.md) for architecture and evaluation gate details.

## License

Apache-2.0.
