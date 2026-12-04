"""Lifecycle wrapper for the threaded mock Zasp HTTP server."""

from __future__ import annotations

import socketserver
import threading
from http.server import ThreadingHTTPServer
from types import TracebackType

from tools.mock_zasp.handler import MockZaspRequestHandler
from tools.mock_zasp.state import MockZaspState


class _StatefulHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, server_address: tuple[str, int], state: MockZaspState) -> None:
        self.state = state
        super().__init__(server_address, MockZaspRequestHandler)

    def server_bind(self) -> None:
        # Skip socket.getfqdn() which can stall >10s on macOS runners doing reverse DNS.
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host)
        self.server_port = int(port)


class MockZaspServer:
    """In-process threaded mock Zasp server for tests and E2E suites."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        *,
        valid_tokens: set[str] | None = None,
        reporting_mode: str = "metadata_only",
    ) -> None:
        self.host = host
        self._requested_port = port
        self.state = MockZaspState(
            valid_tokens=valid_tokens if valid_tokens is not None else {"zasp_sensor_v1.dev_token"},
            reporting_mode=reporting_mode,
        )
        self._httpd: _StatefulHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        if self._httpd is None:
            raise RuntimeError("MockZaspServer is not started")
        return int(self._httpd.server_address[1])

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> MockZaspServer:
        if self._httpd is not None:
            return self
        self._httpd = _StatefulHTTPServer((self.host, self._requested_port), self.state)
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
            name="mock-zasp-server",
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._httpd is None:
            return
        self._httpd.shutdown()
        self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        self._httpd = None
        self._thread = None

    def __enter__(self) -> MockZaspServer:
        return self.start()

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        _ = (exc_type, exc_val, exc_tb)
        self.stop()
