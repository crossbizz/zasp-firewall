# Quickstart

Run your first protected app and see a blocked attack in under two minutes with no account, token, sidecar, or outbound network traffic.

## Python (3 steps)

### 1. Install

```bash
pip install zasp-firewall
```

Requires Python 3.10-3.13. Prebuilt wheels bundle the compiled Rust core with zero runtime dependencies.

### 2. Enable in your app

Call `zasp_firewall.protect()` once at startup before importing your web framework, or launch without code changes using the CLI wrapper:

```python
# app.py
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

Start the app with either option:

```bash
# Option A: app.py calls zasp_firewall.protect()
uvicorn app:app --port 8000

# Option B: zero-code wrapper (no zasp_firewall import needed in app.py)
zasp-firewall run -- uvicorn app:app --port 8000
```

### 3. Verify a blocked attack and run diagnostics

```bash
# Benign request -> 200 OK
curl -i "http://127.0.0.1:8000/users?name=alice"

# SQL injection -> 403 Forbidden ({"error": "request_blocked", "request_id": "req_..."})
curl -i "http://127.0.0.1:8000/users?name=alice%27%20OR%201%3D1--"

# Check active hooks, policy validity, and standalone status
zasp-firewall doctor
```

## Node.js (3 steps)

### 1. Install

```bash
npm install @zasp/firewall
```

Requires Node.js 18-24. Ships with the compiled Rust WebAssembly core inside `dist/` and zero runtime dependencies.

### 2. Enable via `--import` (zero code changes)

Create `app.mjs` with Express and `better-sqlite3` (no firewall import required):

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

Start Node with the preload hook:

```bash
node --import @zasp/firewall/register app.mjs
```

### 3. Verify a blocked attack and run diagnostics

```bash
# Benign request -> 200 OK
curl -i "http://127.0.0.1:3000/users?name=alice"

# SQL injection -> 403 Forbidden ({"error": "request_blocked", "request_id": "req_..."})
curl -i "http://127.0.0.1:3000/users?name=alice%27%20OR%201%3D1--"

# Check active hooks, policy validity, and standalone status
npx zasp-firewall doctor
```

## Running from a repository checkout

If you cloned this repository and want to test without installing from PyPI or npm:

```bash
# Python (uses the built local venv)
.venv/bin/zasp-firewall doctor
.venv/bin/uvicorn app:app --app-dir examples/python-fastapi --port 8000

# Node.js (uses the built dist/ and local packages/node/node_modules)
node packages/node/dist/cli.js doctor
NODE_PATH="$PWD/packages/node/node_modules" \
  node --import ./packages/node/dist/register.js examples/node-express/app.mjs
```

## Optional configuration

`zasp-firewall` runs standalone in `block` mode by default.

- **Local policy file**: place `zasp-firewall.toml` in your working directory or set `ZASP_FIREWALL_POLICY_FILE=/path/to/policy.toml`. Edits reload live without restarting the process:

  ```toml
  [firewall]
  mode = "block" # "block" | "monitor" | "off"

  [rules]
  sql_injection = "block"
  shell_injection = "block"
  path_traversal = "block"
  ssrf = "block"
  nosql_injection = "block"
  prototype_pollution = "block"

  [guardrails]
  "pii.us_ssn" = "redact"
  "secret.private_key" = "block"
  tool_result_injection_mode = "block"
  ```

- **Local JSONL audit log**: set `ZASP_FIREWALL_LOG_FILE=./zasp-events.jsonl` (or `[reporting].file_path` in `zasp-firewall.toml`) to write schema-validated metadata events locally.
- **Optional Zasp platform reporting**: set both `ZASP_URL` and `ZASP_TOKEN` to ship gzipped metadata events and heartbeats over HTTPS. Raw queries, prompts, and request bodies are never sent. When unset, zero outbound connections are made:

  ```bash
  export ZASP_URL="https://ingest.zasp.example"
  export ZASP_TOKEN="zasp_live_..."
  ```

- **Optional ONNX prompt-injection classifier**: install `pip install "zasp-firewall[ml]"` for Python or `npm install @zasp/firewall-ml` for Node.js.

## Next steps

- [Configuration reference](configuration.md) for all environment variables and `zasp-firewall.toml` sections.
- [Protection rules](protection-rules.md) for detector mechanics and default modes.
- [Integrations](integrations.md) for FastAPI, Flask, Django, Express, Fastify, Next.js, Prisma, LLM SDKs, and MCP.
- [API and CLI reference](api-and-cli.md) for `set_user`, `set_tenant`, `on_block`, and `doctor`.
- [Runnable examples](../examples/README.md) to try every feature locally with zero API keys.
