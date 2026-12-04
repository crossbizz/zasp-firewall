# Runnable Examples

Every example below runs locally with no external API keys, no database servers, and no Zasp account.

| Example | What it demonstrates | Run from repo checkout |
| --- | --- | --- |
| [`python-fastapi`](python-fastapi/README.md) | FastAPI + SQLite blocking SQLi, path traversal, and `/login` rate limits while allowing `O'Reilly` | `.venv/bin/uvicorn app:app --app-dir examples/python-fastapi --port 8000` |
| [`node-express`](node-express/README.md) | Express + `better-sqlite3` with zero firewall imports blocking SQLi, prototype pollution, and `/login` rate limits | `cd examples/node-express && NODE_PATH="$PWD/../../packages/node/node_modules" node --import ../../packages/node/dist/register.js app.mjs` |
| [`python-llm-guardrails`](python-llm-guardrails/README.md) | Real OpenAI SDK against a local stub server showing PII/API key redaction and tool-result indirect prompt injection blocking | `.venv/bin/python examples/python-llm-guardrails/demo.py` |
| [`mcp-governance`](mcp-governance/README.md) | Role-based MCP tool authorization (`isError=True` on deny) and `tools/list` filtering of poisoned tool descriptions | `.venv/bin/python examples/mcp-governance/demo.py` |
| [`policy-live-reload`](policy-live-reload/README.md) | Live `zasp-firewall.toml` reload (`block` -> `monitor` -> invalid edit rejected -> `block`) and local JSONL audit export | `.venv/bin/python examples/policy-live-reload/demo.py` |

With published packages installed (`pip install zasp-firewall` or `npm install @zasp/firewall`), replace `.venv/bin/python` with `python` and `--import ../../packages/node/dist/register.js` with `--import @zasp/firewall/register`.
