"""Local offline stub AWS Bedrock Runtime HTTP server with real AWS EventStream framing."""

from __future__ import annotations

import base64
import json
import socketserver
import struct
import threading
import urllib.parse
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


class _FastThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def server_bind(self) -> None:
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host)
        self.server_port = int(port)


def encode_event_stream_frame(headers: dict[str, str], payload: bytes) -> bytes:
    """Encode a single AWS EventStream binary message (`application/vnd.amazon.eventstream`)."""
    header_buf = bytearray()
    for name, value in headers.items():
        name_b = name.encode("utf-8")
        val_b = value.encode("utf-8")
        header_buf.append(len(name_b))
        header_buf.extend(name_b)
        header_buf.append(7)  # string header value type
        header_buf.extend(struct.pack(">H", len(val_b)))
        header_buf.extend(val_b)

    headers_bytes = bytes(header_buf)
    total_len = 12 + len(headers_bytes) + len(payload) + 4
    prelude = struct.pack(">II", total_len, len(headers_bytes))
    prelude_crc = struct.pack(">I", zlib.crc32(prelude) & 0xFFFFFFFF)
    body = prelude + prelude_crc + headers_bytes + payload
    msg_crc = struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)
    return body + msg_crc


def _split_chunks(text: str, size: int) -> list[str]:
    if not text:
        return [""]
    step = max(1, size)
    return [text[i : i + step] for i in range(0, len(text), step)]


class StubBedrockServer:
    """Zero-network local Bedrock Runtime stub for boto3 integration tests."""

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.response_text: str = "Hello from local Bedrock stub."
        self.stream_chunk_size: int = 4
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    @property
    def endpoint_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def reset(self, *, response_text: str | None = None, stream_chunk_size: int = 4) -> None:
        with self._lock:
            self.requests.clear()
            if response_text is not None:
                self.response_text = response_text
            self.stream_chunk_size = stream_chunk_size

    def start(self) -> None:
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0") or 0)
                raw = self.rfile.read(length) if length > 0 else b""
                raw_text = raw.decode("utf-8", errors="replace")
                try:
                    parsed = json.loads(raw_text) if raw_text else {}
                except ValueError:
                    parsed = {}

                decoded_path = urllib.parse.unquote(self.path)
                with parent._lock:
                    parent.requests.append(
                        {
                            "path": decoded_path,
                            "raw": raw_text,
                            "json": parsed,
                            "headers": dict(self.headers.items()),
                        }
                    )
                    resp_text = parent.response_text
                    chunk_sz = parent.stream_chunk_size

                if decoded_path.endswith("/converse-stream"):
                    self._send_converse_stream(resp_text, chunk_sz)
                elif decoded_path.endswith("/converse"):
                    self._send_json(
                        {
                            "output": {
                                "message": {
                                    "role": "assistant",
                                    "content": [{"text": resp_text}],
                                }
                            },
                            "stopReason": "end_turn",
                            "usage": {"inputTokens": 10, "outputTokens": 10, "totalTokens": 20},
                            "metrics": {"latencyMs": 1},
                        }
                    )
                elif decoded_path.endswith("/invoke-with-response-stream"):
                    self._send_invoke_stream(decoded_path, parsed, resp_text, chunk_sz)
                elif decoded_path.endswith("/invoke"):
                    self._send_invoke_json(decoded_path, parsed, resp_text)
                else:
                    self._send_json({"error": "not_found"}, status=404)

            def _send_json(self, obj: dict[str, Any], status: int = 200) -> None:
                body = json.dumps(obj).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _send_invoke_json(
                self, path: str, req_json: dict[str, Any], resp_text: str
            ) -> None:
                lower = path.lower()
                if "titan" in lower or "inputText" in req_json:
                    payload = {"inputTextTokenCount": 5, "results": [{"outputText": resp_text}]}
                elif "llama" in lower or "prompt" in req_json:
                    payload = {"generation": resp_text, "stop_reason": "stop"}
                elif "nova" in lower:
                    payload = {
                        "output": {
                            "message": {
                                "role": "assistant",
                                "content": [{"text": resp_text}],
                            }
                        },
                        "stopReason": "end_turn",
                    }
                else:
                    payload = {
                        "id": "msg_bedrock_1",
                        "type": "message",
                        "role": "assistant",
                        "content": [{"type": "text", "text": resp_text}],
                        "stop_reason": "end_turn",
                    }
                self._send_json(payload)

            def _send_converse_stream(self, resp_text: str, chunk_sz: int) -> None:
                frames = [
                    encode_event_stream_frame(
                        {
                            ":message-type": "event",
                            ":event-type": "messageStart",
                            ":content-type": "application/json",
                        },
                        json.dumps({"role": "assistant"}).encode("utf-8"),
                    )
                ]
                for piece in _split_chunks(resp_text, chunk_sz):
                    frames.append(
                        encode_event_stream_frame(
                            {
                                ":message-type": "event",
                                ":event-type": "contentBlockDelta",
                                ":content-type": "application/json",
                            },
                            json.dumps({"contentBlockIndex": 0, "delta": {"text": piece}}).encode(
                                "utf-8"
                            ),
                        )
                    )
                frames.append(
                    encode_event_stream_frame(
                        {
                            ":message-type": "event",
                            ":event-type": "contentBlockStop",
                            ":content-type": "application/json",
                        },
                        json.dumps({"contentBlockIndex": 0}).encode("utf-8"),
                    )
                )
                frames.append(
                    encode_event_stream_frame(
                        {
                            ":message-type": "event",
                            ":event-type": "messageStop",
                            ":content-type": "application/json",
                        },
                        json.dumps({"stopReason": "end_turn"}).encode("utf-8"),
                    )
                )
                wire = b"".join(frames)
                self.send_response(200)
                self.send_header("Content-Type", "application/vnd.amazon.eventstream")
                self.send_header("Content-Length", str(len(wire)))
                self.end_headers()
                self.wfile.write(wire)

            def _send_invoke_stream(
                self, path: str, req_json: dict[str, Any], resp_text: str, chunk_sz: int
            ) -> None:
                lower = path.lower()
                frames: list[bytes] = []
                for piece in _split_chunks(resp_text, chunk_sz):
                    if "titan" in lower or "inputText" in req_json:
                        inner = json.dumps({"outputText": piece}).encode("utf-8")
                    elif "llama" in lower or "prompt" in req_json:
                        inner = json.dumps({"generation": piece}).encode("utf-8")
                    else:
                        inner = json.dumps(
                            {
                                "type": "content_block_delta",
                                "index": 0,
                                "delta": {"type": "text_delta", "text": piece},
                            }
                        ).encode("utf-8")
                    envelope = json.dumps({"bytes": base64.b64encode(inner).decode("ascii")})
                    frames.append(
                        encode_event_stream_frame(
                            {
                                ":message-type": "event",
                                ":event-type": "chunk",
                                ":content-type": "application/json",
                            },
                            envelope.encode("utf-8"),
                        )
                    )
                if "titan" not in lower and "llama" not in lower and "inputText" not in req_json:
                    stop_inner = json.dumps({"type": "message_stop"}).encode("utf-8")
                    stop_env = json.dumps({"bytes": base64.b64encode(stop_inner).decode("ascii")})
                    frames.append(
                        encode_event_stream_frame(
                            {
                                ":message-type": "event",
                                ":event-type": "chunk",
                                ":content-type": "application/json",
                            },
                            stop_env.encode("utf-8"),
                        )
                    )
                wire = b"".join(frames)
                self.send_response(200)
                self.send_header("Content-Type", "application/vnd.amazon.eventstream")
                self.send_header("Content-Length", str(len(wire)))
                self.end_headers()
                self.wfile.write(wire)

        self._server = _FastThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self._server.server_address[1])
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None

    def __enter__(self) -> StubBedrockServer:
        self.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self.stop()
