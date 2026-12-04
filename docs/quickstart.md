# zasp-firewall Quickstart

Go from a fresh environment to your first blocked attack in under five minutes — with no token, no sidecar, and no outbound network traffic required.

## Python (3 steps)

### 1. Install

```bash
pip install zasp-firewall
```

Requires Python 3.10–3.13. Prebuilt wheels include the compiled Rust detection core with zero runtime dependencies.

### 2. Enable in your app

Call `zasp_firewall.protect()` once at startup (before importing your framework), **or** launch without code changes via the CLI wrapper:

```python
# Option A: one line at startup (app.py)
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
    return {"rows": db.execute(f"SELECT id, name FROM users WHERE name = '{name}'").fetchall()}
```

```bash
# Run with uvicorn (Option A):
uvicorn app:app --port 8000

# Option B: zero-code wrapper (no import needed in app.py):
zasp-firewall run -- uvicorn app:app --port 8000
```

### 3. Verify your first blocked attack and run diagnostics

```bash
# Benign request -> 200 OK
curl -i "http://127.0.0.1:8000/users?name=alice"

# SQL injection attack -> 403 Forbidden ({"error": "request_blocked", "request_id": "req_..."})
curl -i "http://127.0.0.1:8000/users?name=alice%27%20OR%201%3D1--"

# Inspect active hooks, versions, policy, and standalone status
zasp-firewall doctor
```

---

## Node.js (3 steps)

### 1. Install

```bash
npm install @zasp/firewall
```

Requires Node.js 18–24. Ships with the compiled Rust WebAssembly core bundled inside `dist/` and zero runtime dependencies.

### 2. Enable via `--import` (zero code changes)

Create `app.mjs` (or use your existing Express, Fastify, or Next.js app):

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

Start with the preload hook:

```bash
node --import @zasp/firewall/register app.mjs
```

### 3. Verify your first blocked attack and run diagnostics

```bash
# Benign request -> 200 OK
curl -i "http://127.0.0.1:3000/users?name=alice"

# SQL injection attack -> 403 Forbidden ({"error": "request_blocked", "request_id": "req_..."})
curl -i "http://127.0.0.1:3000/users?name=alice%27%20OR%201%3D1--"

# Inspect active hooks, versions, policy, and standalone status
npx zasp-firewall doctor
```

---

## Configuration (optional)

`zasp-firewall` runs fully standalone in `block` mode by default.

- **Local policy file**: drop a `zasp-firewall.toml` in your working directory (or set `ZASP_POLICY_FILE=/path/to/policy.toml`). Changes reload live without restarting your process:

  ```toml
  mode = "block" # "block" | "monitor" | "off"

  [rules]
  sql_injection = "block"
  shell_injection = "block"
  path_traversal = "block"
  ssrf = "block"
  llm_guardrails = "block"
  mcp_tools = "block"
  ```

- **Optional Zasp platform reporting**: set `ZASP_URL` and `ZASP_TOKEN` to ship privacy-safe metadata events and heartbeats (never raw queries, prompts, or request bodies) over batched HTTPS. When unset, zero outbound connections are made:

  ```bash
  export ZASP_URL="https://ingest.zasp.example/v1/firewall"
  export ZASP_TOKEN="zasp_live_..."
  ```

- **Local JSONL audit log**: set `ZASP_EVENTS_FILE=./zasp-events.jsonl` to write schema-validated metadata events locally.
- **Optional ONNX prompt-injection classifier**: install `pip install "zasp-firewall[ml]"` (Python) or `npm install @zasp/firewall-ml` (Node.js).
