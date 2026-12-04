"""CLI entrypoint for running the mock Zasp server standalone."""

from __future__ import annotations

import argparse
import signal
import sys
import time

from tools.mock_zasp.server import MockZaspServer


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the mock Zasp platform server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--token", default="zasp_sensor_v1.dev_token")
    parser.add_argument("--mode", choices=["metadata_only", "full"], default="metadata_only")
    args = parser.parse_args(argv)

    server = MockZaspServer(
        host=args.host,
        port=args.port,
        valid_tokens={args.token},
        reporting_mode=args.mode,
    )
    server.start()
    print(f"mock-zasp-server listening on {server.url}", flush=True)

    stop_requested = False

    def _handle_signal(_signum: int, _frame: object) -> None:
        nonlocal stop_requested
        stop_requested = True

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)
    try:
        while not stop_requested:
            time.sleep(0.2)
    finally:
        server.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
