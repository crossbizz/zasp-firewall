# Python LLM Guardrails Example

Self-contained script that starts a local stub OpenAI-compatible HTTP server in-process (no API key, no external network) and calls it with the real `openai` SDK under `zasp_firewall.protect()`.

What it shows:

1. A prompt containing a fake US SSN and API key is redacted to `[REDACTED:pii.us_ssn]` and `[REDACTED:secret.generic_api_key]` before reaching the server.
2. Indirect prompt injection inside a `role="tool"` message raises `FirewallBlockedError` locally with zero requests reaching the server.
3. A benign prompt passes through unchanged.

## Run

From a repository checkout:

```bash
.venv/bin/python examples/python-llm-guardrails/demo.py
```

With installed packages (`pip install zasp-firewall openai`):

```bash
python examples/python-llm-guardrails/demo.py
```
