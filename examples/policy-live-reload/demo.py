"""Demonstrates live zasp-firewall.toml reload without restarting + local JSONL audit export."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent


def _wait_for(predicate, *, timeout_s: float = 2.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.03)
    raise TimeoutError("Timed out waiting for policy watcher update")


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="zasp-live-reload-") as tmp:
        tmp_dir = Path(tmp)
        policy_path = tmp_dir / "zasp-firewall.toml"
        log_path = tmp_dir / "zasp-events.jsonl"
        shutil.copyfile(HERE / "zasp-firewall.toml", policy_path)

        os.environ["ZASP_FIREWALL_POLICY_FILE"] = str(policy_path)
        os.environ["ZASP_FIREWALL_LOG_FILE"] = str(log_path)
        os.environ["ZASP_POLICY_POLL_INTERVAL_MS"] = "40"
        os.environ["ZASP_FLUSH_INTERVAL_MS"] = "40"

        import zasp_firewall
        from zasp_firewall.runtime import get_runtime

        zasp_firewall.protect()

        from fastapi import FastAPI
        from fastapi.testclient import TestClient

        app = FastAPI()
        db = sqlite3.connect(":memory:", check_same_thread=False)
        db.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
        db.execute("INSERT INTO users (name) VALUES ('alice')")
        db.commit()

        @app.get("/users")
        def get_user(name: str):
            sql = f"SELECT id, name FROM users WHERE name = '{name}'"
            return {"rows": db.execute(sql).fetchall()}

        client = TestClient(app)
        runtime = get_runtime()
        attack_payload = "alice' OR 1=1--"

        # 1. Initial policy (mode = "block"): SQL injection returns 403.
        r1 = client.get("/users", params={"name": attack_payload})
        print(f"1) Initial policy (mode=block): HTTP {r1.status_code} {r1.json()}")
        assert r1.status_code == 403

        # 2. Live edit to mode = "monitor" (no process restart).
        reloads_before = runtime.policy_reload_count
        policy_path.write_text('[firewall]\nmode = "monitor"\n', encoding="utf-8")
        _wait_for(lambda: runtime.policy_reload_count > reloads_before)

        r2 = client.get("/users", params={"name": attack_payload})
        print(f"2) After live edit to mode=monitor: HTTP {r2.status_code} (monitored, not blocked)")
        assert r2.status_code == 200

        # 3. Invalid TOML edit is rejected and keeps the previous monitor policy active.
        errors_before = runtime.policy_error_count
        policy_path.write_text("[unknown_section]\nbad_key = 123\n", encoding="utf-8")
        _wait_for(lambda: runtime.policy_error_count > errors_before)

        r3 = client.get("/users", params={"name": attack_payload})
        print(
            f"3) After invalid TOML edit: rejected (errors={runtime.policy_error_count}), "
            f"previous mode=monitor kept -> HTTP {r3.status_code}"
        )
        assert r3.status_code == 200

        # 4. Live edit back to mode = "block": attack is blocked again.
        reloads_before = runtime.policy_reload_count
        policy_path.write_text('[firewall]\nmode = "block"\n', encoding="utf-8")
        _wait_for(lambda: runtime.policy_reload_count > reloads_before)

        r4 = client.get("/users", params={"name": attack_payload})
        print(f"4) After live edit back to mode=block: HTTP {r4.status_code} {r4.json()}")
        assert r4.status_code == 403

        # 5. Flush and inspect local JSONL audit export (ZASP_FIREWALL_LOG_FILE).
        zasp_firewall.shutdown(timeout_ms=500.0)
        raw_log = log_path.read_text(encoding="utf-8")
        records = [json.loads(line) for line in raw_log.splitlines() if line.strip()]
        event_batches = [rec for rec in records if rec.get("kind") == "events"]
        all_events = [ev for batch in event_batches for ev in batch.get("events", [])]
        actions = [ev.get("action") for ev in all_events]

        print(
            f"5) Local JSONL audit records written: {len(records)} lines, {len(all_events)} events"
        )
        print(f"   Recorded actions: {actions}")
        assert "block" in actions
        assert "monitor" in actions
        assert attack_payload not in raw_log, "Raw SQL payload must never appear in audit logs"
        print("   Privacy check: raw SQL payload absent from JSONL log.")

    print("\nAll live-reload and JSONL export checks passed.")


if __name__ == "__main__":
    main()
