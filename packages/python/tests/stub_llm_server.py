"""Local zero-network stub OpenAI + Anthropic HTTP server for unit & integration tests."""

from __future__ import annotations

import json
import socketserver
import threading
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


class StubLlmServer:
    """In-process HTTP stub speaking OpenAI (Chat + Responses) and Anthropic Messages + SSE."""

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.next_response_text: str = "Hello! Everything looks good."
        self.stream_chunk_size: int = 4
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def reset(self, *, response_text: str = "Hello! Everything looks good.") -> None:
        with self._lock:
            self.requests.clear()
            self.next_response_text = response_text

    @property
    def base_url(self) -> str:
        assert self._server is not None
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    @property
    def openai_base_url(self) -> str:
        return f"{self.base_url}/v1"

    def __enter__(self) -> StubLlmServer:
        parent = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length > 0 else b"{}"
                raw_text = raw.decode("utf-8", errors="replace")
                try:
                    parsed = json.loads(raw_text)
                except ValueError:
                    parsed = {}

                with parent._lock:
                    parent.requests.append(
                        {
                            "path": self.path,
                            "body": parsed,
                            "raw": raw_text,
                        }
                    )
                    reply_text = parent.next_response_text
                    chunk_size = max(1, parent.stream_chunk_size)

                model = str(parsed.get("model") or "stub-model")
                stream = bool(parsed.get("stream", False))

                if self.path.endswith("/chat/completions"):
                    if stream:
                        self._send_openai_chat_sse(model, reply_text, chunk_size)
                    else:
                        self._send_json(
                            {
                                "id": "chatcmpl-stub-1",
                                "object": "chat.completion",
                                "created": 1700000000,
                                "model": model,
                                "choices": [
                                    {
                                        "index": 0,
                                        "message": {
                                            "role": "assistant",
                                            "content": reply_text,
                                        },
                                        "finish_reason": "stop",
                                    }
                                ],
                                "usage": {
                                    "prompt_tokens": 5,
                                    "completion_tokens": 5,
                                    "total_tokens": 10,
                                },
                            }
                        )
                    return

                if self.path.endswith("/responses"):
                    if stream:
                        self._send_openai_responses_sse(model, reply_text, chunk_size)
                    else:
                        self._send_json(_make_response_obj(model, reply_text))
                    return

                if self.path.endswith("/messages"):
                    if stream:
                        self._send_anthropic_sse(model, reply_text, chunk_size)
                    else:
                        self._send_json(
                            {
                                "id": "msg_stub_1",
                                "type": "message",
                                "role": "assistant",
                                "model": model,
                                "content": [{"type": "text", "text": reply_text}],
                                "stop_reason": "end_turn",
                                "stop_sequence": None,
                                "usage": {"input_tokens": 5, "output_tokens": 5},
                            }
                        )
                    return

                if ":streamGenerateContent" in self.path:
                    self._send_gemini_sse(reply_text, chunk_size)
                    return

                if ":generateContent" in self.path:
                    self._send_json(
                        {
                            "candidates": [
                                {
                                    "content": {
                                        "role": "model",
                                        "parts": [{"text": reply_text}],
                                    },
                                    "finishReason": "STOP",
                                    "index": 0,
                                }
                            ]
                        }
                    )
                    return

                self._send_json({"error": {"message": "not found"}}, status=404)

            def _send_json(self, obj: dict[str, Any], status: int = 200) -> None:
                data = json.dumps(obj).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _send_sse(self, events: list[str]) -> None:
                payload = "".join(events).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def _send_openai_chat_sse(self, model: str, text: str, step: int) -> None:
                events: list[str] = []
                for idx in range(0, len(text), step):
                    piece = text[idx : idx + step]
                    chunk = {
                        "id": "chatcmpl-stub-stream",
                        "object": "chat.completion.chunk",
                        "created": 1700000000,
                        "model": model,
                        "choices": [
                            {
                                "index": 0,
                                "delta": {"role": "assistant", "content": piece},
                                "finish_reason": None,
                            }
                        ],
                    }
                    events.append(f"data: {json.dumps(chunk)}\n\n")
                final = {
                    "id": "chatcmpl-stub-stream",
                    "object": "chat.completion.chunk",
                    "created": 1700000000,
                    "model": model,
                    "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                }
                events.append(f"data: {json.dumps(final)}\n\n")
                events.append("data: [DONE]\n\n")
                self._send_sse(events)

            def _send_openai_responses_sse(self, model: str, text: str, step: int) -> None:
                events: list[str] = []
                seq = 0
                created = {
                    "type": "response.created",
                    "sequence_number": seq,
                    "response": _make_response_obj(model, "", status="in_progress"),
                }
                events.append(f"event: response.created\ndata: {json.dumps(created)}\n\n")
                seq += 1
                for idx in range(0, len(text), step):
                    piece = text[idx : idx + step]
                    delta = {
                        "type": "response.output_text.delta",
                        "sequence_number": seq,
                        "item_id": "msg_stub_1",
                        "output_index": 0,
                        "content_index": 0,
                        "delta": piece,
                        "logprobs": [],
                    }
                    events.append(
                        f"event: response.output_text.delta\ndata: {json.dumps(delta)}\n\n"
                    )
                    seq += 1
                done = {
                    "type": "response.output_text.done",
                    "sequence_number": seq,
                    "item_id": "msg_stub_1",
                    "output_index": 0,
                    "content_index": 0,
                    "text": text,
                    "logprobs": [],
                }
                events.append(f"event: response.output_text.done\ndata: {json.dumps(done)}\n\n")
                seq += 1
                completed = {
                    "type": "response.completed",
                    "sequence_number": seq,
                    "response": _make_response_obj(model, text, status="completed"),
                }
                events.append(f"event: response.completed\ndata: {json.dumps(completed)}\n\n")
                self._send_sse(events)

            def _send_anthropic_sse(self, model: str, text: str, step: int) -> None:
                events: list[str] = []
                msg_start = {
                    "type": "message_start",
                    "message": {
                        "id": "msg_stub_stream",
                        "type": "message",
                        "role": "assistant",
                        "model": model,
                        "content": [],
                        "stop_reason": None,
                        "stop_sequence": None,
                        "usage": {"input_tokens": 5, "output_tokens": 1},
                    },
                }
                events.append(f"event: message_start\ndata: {json.dumps(msg_start)}\n\n")
                blk_start = {
                    "type": "content_block_start",
                    "index": 0,
                    "content_block": {"type": "text", "text": ""},
                }
                events.append(f"event: content_block_start\ndata: {json.dumps(blk_start)}\n\n")
                for idx in range(0, len(text), step):
                    piece = text[idx : idx + step]
                    delta = {
                        "type": "content_block_delta",
                        "index": 0,
                        "delta": {"type": "text_delta", "text": piece},
                    }
                    events.append(f"event: content_block_delta\ndata: {json.dumps(delta)}\n\n")
                blk_stop = {"type": "content_block_stop", "index": 0}
                events.append(f"event: content_block_stop\ndata: {json.dumps(blk_stop)}\n\n")
                msg_delta = {
                    "type": "message_delta",
                    "delta": {"stop_reason": "end_turn", "stop_sequence": None},
                    "usage": {"output_tokens": 5},
                }
                events.append(f"event: message_delta\ndata: {json.dumps(msg_delta)}\n\n")
                events.append('event: message_stop\ndata: {"type":"message_stop"}\n\n')
                self._send_sse(events)

            def _send_gemini_sse(self, text: str, step: int) -> None:
                events: list[str] = []
                for idx in range(0, len(text), step):
                    piece = text[idx : idx + step]
                    is_last = idx + step >= len(text)
                    chunk: dict[str, Any] = {
                        "candidates": [
                            {
                                "content": {
                                    "role": "model",
                                    "parts": [{"text": piece}],
                                },
                                "index": 0,
                                **({"finishReason": "STOP"} if is_last else {}),
                            }
                        ]
                    }
                    events.append(f"data: {json.dumps(chunk)}\n\n")
                self._send_sse(events)

        self._server = _FastThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2)


def _make_response_obj(model: str, text: str, *, status: str = "completed") -> dict[str, Any]:
    return {
        "id": "resp_stub_1",
        "object": "response",
        "created_at": 1700000000,
        "status": status,
        "error": None,
        "incomplete_details": None,
        "instructions": None,
        "max_output_tokens": None,
        "model": model,
        "output": [
            {
                "id": "msg_stub_1",
                "type": "message",
                "status": "completed",
                "role": "assistant",
                "content": [
                    {
                        "type": "output_text",
                        "text": text,
                        "annotations": [],
                    }
                ],
            }
        ],
        "parallel_tool_calls": True,
        "temperature": 1.0,
        "tool_choice": "auto",
        "tools": [],
        "top_p": 1.0,
    }
