"""HTTP request handler implementing mock Zasp firewall and platform endpoints."""

from __future__ import annotations

import gzip
import json
import re
import time
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler
from typing import Any

from spec.validator import validate_document
from tools.mock_zasp.state import FaultConfig, MockZaspState

MAX_COMPRESSED_BYTES = 256 * 1024
SENSOR_COVERAGE_RE = re.compile(r"^/api/v1/sensors/([^/]+)/coverage$")


class MockZaspRequestHandler(BaseHTTPRequestHandler):
    """Serves firewall endpoints, existing Zasp read endpoints, faults, and canary checks."""

    protocol_version = "HTTP/1.1"

    @property
    def state(self) -> MockZaspState:
        return self.server.state  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        _ = (format, args)

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any] | None,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = b"" if payload is None else json.dumps(payload).encode("utf-8")
        self.send_response(status)
        if payload is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _send_error_body(
        self,
        status: int,
        code: str,
        message: str,
        *,
        retryable: bool = False,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self._send_json(
            status,
            {
                "code": code,
                "message": message,
                "correlation_id": str(uuid.uuid4()),
                "retryable": retryable,
            },
            extra_headers=extra_headers,
        )

    def _check_auth(self) -> bool:
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            self._send_error_body(401, "unauthorized", "Missing Bearer token")
            return False
        token = auth[len("Bearer ") :].strip()
        if token not in self.state.valid_tokens:
            self._send_error_body(401, "unauthorized", "Invalid sensor token")
            return False
        return True

    def _apply_fault(self, path: str) -> bool:
        fault = self.state.consume_fault(path)
        if fault is None:
            return False
        if fault.delay_ms > 0:
            time.sleep(fault.delay_ms / 1000.0)
        if fault.malformed_body:
            raw = b"{malformed-zasp-response!!!"
            self.send_response(fault.status or 200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return True
        if fault.status is not None:
            headers: dict[str, str] = {}
            if fault.retry_after is not None:
                headers["Retry-After"] = str(fault.retry_after)
            retryable = fault.status in {429, 500, 502, 503, 504}
            self._send_error_body(
                fault.status,
                f"injected_{fault.status}",
                f"Injected fault status {fault.status}",
                retryable=retryable,
                extra_headers=headers,
            )
            return True
        return False

    def _read_body(self) -> tuple[bytes, bytes] | None:
        length = int(self.headers.get("Content-Length", "0"))
        if length > MAX_COMPRESSED_BYTES:
            self._send_error_body(413, "payload_too_large", "Body exceeds 256 KB limit")
            return None
        raw = self.rfile.read(length) if length > 0 else b""
        encoding = (self.headers.get("Content-Encoding") or "").lower().strip()
        if encoding == "gzip":
            try:
                decoded = gzip.decompress(raw)
            except OSError:
                self._send_error_body(400, "invalid_gzip", "Malformed gzip body")
                return None
            return raw, decoded
        return raw, raw

    def _scan_canaries(self, path: str, raw: bytes, decoded: bytes) -> bool:
        hits = self.state.canary_scanner.scan(path, self.path.encode("utf-8"), raw, decoded)
        if not hits:
            return False
        with self.state._lock:
            self.state.canary_hits.extend(hits)
        names = sorted({h.canary_name for h in hits})
        self._send_error_body(
            422,
            "canary_detected",
            f"Privacy violation: canary leaked ({', '.join(names)})",
            retryable=False,
        )
        return True

    def _parse_json(self, decoded: bytes) -> dict[str, Any] | None:
        try:
            obj = json.loads(decoded.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_error_body(400, "invalid_json", "Body is not valid UTF-8 JSON")
            return None
        if not isinstance(obj, dict):
            self._send_error_body(400, "invalid_json", "Body must be a JSON object")
            return None
        return obj

    def do_GET(self) -> None:  # noqa: N802
        path = urllib.parse.urlsplit(self.path).path
        if path == "/_mock/state":
            with self.state._lock:
                self._send_json(
                    200,
                    {
                        "events_count": len(self.state.events),
                        "heartbeats_count": len(self.state.heartbeats),
                        "heartbeats": list(self.state.heartbeats),
                        "inventories_count": len(self.state.inventories),
                        "inventories": list(self.state.inventories),
                        "config_requests": self.state.config_requests,
                        "config_304_count": self.state.config_304_count,
                        "canary_hits": [
                            {
                                "endpoint": h.endpoint,
                                "canary_name": h.canary_name,
                                "encoding": h.encoding,
                            }
                            for h in self.state.canary_hits
                        ],
                        "schema_violations": list(self.state.schema_violations),
                    },
                )
            return

        if not self._check_auth():
            return
        if self._apply_fault(path):
            return

        if path == "/api/v1/firewall/config":
            with self.state._lock:
                self.state.config_requests += 1
            etag = self.state.config_etag
            if self.headers.get("If-None-Match") == etag:
                with self.state._lock:
                    self.state.config_304_count += 1
                self._send_json(304, None, extra_headers={"ETag": etag})
                return
            with self.state._lock:
                cfg = dict(self.state.config)
            self._send_json(200, cfg, extra_headers={"ETag": etag})
            return

        if path == "/api/v1/guardrails/policy":
            self._send_json(200, self.state.guardrails_policy)
            return
        if path == "/api/v1/mcp-registry":
            self._send_json(200, self.state.mcp_registry)
            return
        if path == "/api/v1/gateway/policy":
            self._send_json(200, self.state.gateway_policy)
            return
        if path == "/api/v1/policies":
            self._send_json(200, self.state.runtime_policies)
            return

        cov_match = SENSOR_COVERAGE_RE.match(path)
        if cov_match:
            self._send_json(200, self.state.coverage_for_sensor(cov_match.group(1)))
            return

        self._send_error_body(404, "not_found", f"Unknown path: {path}")

    def do_POST(self) -> None:  # noqa: N802
        path = urllib.parse.urlsplit(self.path).path
        if path.startswith("/_mock/"):
            self._handle_mock_control(path)
            return

        if not self._check_auth():
            return
        if self._apply_fault(path):
            return

        body_pair = self._read_body()
        if body_pair is None:
            return
        raw, decoded = body_pair
        if self._scan_canaries(path, raw, decoded):
            return

        payload = self._parse_json(decoded)
        if payload is None:
            return

        if path == "/api/v1/firewall/events":
            self._handle_events(payload)
        elif path == "/api/v1/firewall/heartbeat":
            self._handle_heartbeat(payload)
        elif path == "/api/v1/firewall/inventory":
            self._handle_inventory(payload)
        else:
            self._send_error_body(404, "not_found", f"Unknown path: {path}")

    def _handle_events(self, payload: dict[str, Any]) -> None:
        events = payload.get("events")
        if (
            payload.get("schema") != "zasp.firewall.events/v1"
            or not isinstance(payload.get("instance_id"), str)
            or not payload["instance_id"]
            or not isinstance(events, list)
            or len(events) > 100
        ):
            with self.state._lock:
                self.state.schema_violations.append("events:invalid_envelope")
            self._send_error_body(400, "invalid_batch", "Malformed events envelope")
            return

        accepted = 0
        duplicates = 0
        rejected: list[dict[str, str]] = []

        for idx, event in enumerate(events):
            single_batch = {
                "schema": payload["schema"],
                "instance_id": payload["instance_id"],
                "events": [event],
            }
            errors = validate_document(
                "events", single_batch, reporting_mode=self.state.reporting_mode
            )
            event_id = (
                event.get("event_id", f"index-{idx}") if isinstance(event, dict) else f"{idx}"
            )
            if errors:
                with self.state._lock:
                    self.state.schema_violations.extend(errors)
                code = (
                    "evidence_disallowed"
                    if any("metadata_only" in e for e in errors)
                    else "invalid_event"
                )
                rejected.append({"event_id": str(event_id), "code": code})
                continue

            with self.state._lock:
                if event_id in self.state.seen_event_ids:
                    duplicates += 1
                else:
                    self.state.seen_event_ids.add(event_id)
                    self.state.events.append(event)
                    accepted += 1

        self._send_json(202, {"accepted": accepted, "duplicates": duplicates, "rejected": rejected})

    def _handle_heartbeat(self, payload: dict[str, Any]) -> None:
        errors = validate_document("heartbeat", payload)
        if errors:
            with self.state._lock:
                self.state.schema_violations.extend(errors)
            self._send_error_body(400, "invalid_heartbeat", "; ".join(errors[:3]))
            return
        with self.state._lock:
            self.state.heartbeats.append(payload)
            resp: dict[str, Any] = {"ok": True, "config_etag": f'"{self.state.config["version"]}"'}
            if self.state.renewed_token:
                resp["renewed_token"] = self.state.renewed_token
        self._send_json(200, resp)

    def _handle_inventory(self, payload: dict[str, Any]) -> None:
        errors = validate_document("inventory", payload)
        if errors:
            with self.state._lock:
                self.state.schema_violations.extend(errors)
            self._send_error_body(400, "invalid_inventory", "; ".join(errors[:3]))
            return
        with self.state._lock:
            self.state.inventories.append(payload)
        self._send_json(200, {"ok": True})

    def _handle_mock_control(self, path: str) -> None:
        body_pair = self._read_body()
        if body_pair is None:
            return
        _, decoded = body_pair
        data = self._parse_json(decoded) if decoded else {}
        if data is None:
            return
        if path == "/_mock/reset":
            self.state.reset()
            self._send_json(200, {"ok": True})
            return
        if path == "/_mock/faults":
            target = str(data.get("path", "*"))
            self.state.set_fault(
                target,
                FaultConfig(
                    status=data.get("status"),
                    retry_after=data.get("retry_after"),
                    delay_ms=int(data.get("delay_ms", 0)),
                    malformed_body=bool(data.get("malformed_body", False)),
                    remaining=data.get("remaining"),
                ),
            )
            self._send_json(200, {"ok": True})
            return
        if path == "/_mock/canaries":
            name = str(data.get("name", "custom"))
            value = str(data.get("value", ""))
            if not value:
                self._send_error_body(400, "invalid_canary", "Canary value required")
                return
            self.state.canary_scanner.add_canary(name, value)
            self._send_json(200, {"ok": True})
            return
        if path == "/_mock/config":
            with self.state._lock:
                for k, v in data.items():
                    if k != "version":
                        self.state.config[k] = v
                if "version" in data and isinstance(data["version"], int):
                    self.state.config["version"] = data["version"]
                else:
                    self.state.config["version"] = int(self.state.config.get("version", 0)) + 1
                version = self.state.config["version"]
                etag = f'"{version}"'
            self._send_json(200, {"ok": True, "etag": etag, "version": version})
            return
        self._send_error_body(404, "not_found", f"Unknown control path: {path}")
