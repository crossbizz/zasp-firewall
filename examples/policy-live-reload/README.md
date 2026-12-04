# Policy Live Reload and Local JSONL Export Example

Self-contained demo showing how `zasp-firewall.toml` reloads live without restarting your application, rejects invalid policy edits while keeping the previous active policy, and writes metadata-only audit events to `ZASP_FIREWALL_LOG_FILE`.

What it shows:

1. Starts in `block` mode (`403` on SQL injection).
2. Edits `zasp-firewall.toml` to `monitor` mode on disk and reloads live (`200` with detection logged).
3. Writes an invalid TOML file (`[unknown_section]`), confirms the reload is rejected, and confirms `monitor` stays active.
4. Edits `zasp-firewall.toml` back to `block` mode (`403` again).
5. Flushes `ZASP_FIREWALL_LOG_FILE`, prints recorded actions, and verifies the raw SQL payload never appears in the JSONL file.

## Run

From a repository checkout:

```bash
.venv/bin/python examples/policy-live-reload/demo.py
```

With installed packages (`pip install zasp-firewall fastapi httpx`):

```bash
python examples/policy-live-reload/demo.py
```
