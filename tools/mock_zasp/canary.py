"""Canary leakage scanner used by the mock Zasp server and privacy gate."""

from __future__ import annotations

import base64
import urllib.parse
from dataclasses import dataclass

DEFAULT_CANARIES: dict[str, str] = {
    "ssn": "000-12-3456-ZASP-CANARY",
    "card": "4111-1111-1111-1111-ZASP-CANARY",
    "api_key": "sk-zasp-canary-secret-token-9876543210",
    "sql_literal": "ZASP_CANARY_SQL_LITERAL_42",
    "prompt": "ZASP_CANARY_PROMPT_SECRET_DO_NOT_LEAK",
}


@dataclass(frozen=True)
class CanaryHit:
    """Record of a canary detected in an outbound payload to the mock server."""

    endpoint: str
    canary_name: str
    encoding: str


class CanaryScanner:
    """Inspect raw and decoded bytes for any registered privacy canary."""

    def __init__(self, initial: dict[str, str] | None = None) -> None:
        self._canaries: dict[str, str] = dict(DEFAULT_CANARIES)
        if initial:
            self._canaries.update(initial)

    def add_canary(self, name: str, value: str) -> None:
        if not value:
            raise ValueError("Canary value must be non-empty")
        self._canaries[name] = value

    def canaries(self) -> dict[str, str]:
        return dict(self._canaries)

    def scan(self, endpoint: str, *blobs: bytes) -> list[CanaryHit]:
        """Scan one or more byte payloads for plain, URL-encoded, or base64 canaries."""
        hits: list[CanaryHit] = []
        seen: set[tuple[str, str]] = set()

        for blob in blobs:
            if not blob:
                continue
            lowered = blob.lower()
            for name, secret in self._canaries.items():
                plain = secret.encode("utf-8").lower()
                url_enc = urllib.parse.quote(secret, safe="").encode("ascii").lower()
                b64_enc = base64.b64encode(secret.encode("utf-8")).lower()
                variants: list[tuple[str, bytes]] = [("plain", plain)]
                if url_enc != plain:
                    variants.append(("url", url_enc))
                if b64_enc != plain:
                    variants.append(("base64", b64_enc))
                for encoding, needle in variants:
                    key = (name, encoding)
                    if key not in seen and needle in lowered:
                        seen.add(key)
                        hits.append(
                            CanaryHit(endpoint=endpoint, canary_name=name, encoding=encoding)
                        )
        return hits
