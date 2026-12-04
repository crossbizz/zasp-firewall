"""Optional ONNX prompt-injection classifier runner with deadline enforcement.

Computes numeric prompt-injection probability offline using a SHA-256-pinned ONNX
model and delegates all threshold, mode, override, kill-switch, and event-emission
decisions to `zasp_firewall._core.Engine`.
"""

from __future__ import annotations

import concurrent.futures
import json
import math
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from zasp_firewall import _core
from zasp_firewall.config import AgentConfig

from .features import FEATURE_DIM, extract_feature_list
from .model_loader import PINNED_MODEL_SHA256, create_onnx_session

DEFAULT_DEADLINE_MS = 20.0
ML_RULE_ID = "ml.prompt_injection"


@dataclass(frozen=True)
class MlClassificationResult:
    """Result returned by `OnnxPromptInjectionClassifier.classify`."""

    action: str
    score: float
    rule_id: str | None = None
    timed_out: bool = False
    latency_ms: float = 0.0
    error: str | None = None


def _build_engine(mode: str, threshold: float | None) -> _core.Engine:
    base_mode = "block" if mode == "block" else "monitor"
    cfg = json.loads(AgentConfig(mode=base_mode).to_core_config_json())
    cfg["rules"][ML_RULE_ID] = {"mode": mode, "failure_mode": "open"}
    if threshold is not None and math.isfinite(threshold) and 0.0 < threshold <= 1.0:
        cfg["ml_injection_threshold_bps"] = max(1, min(10_000, int(round(threshold * 10_000))))
    return _core.Engine(json.dumps(cfg))


class OnnxPromptInjectionClassifier:
    """Offline, fail-open ONNX prompt-injection classifier backed by `zasp-core` policy."""

    def __init__(
        self,
        *,
        engine: _core.Engine | None = None,
        mode: str = "monitor",
        threshold: float | None = None,
        deadline_ms: float = DEFAULT_DEADLINE_MS,
        model_path: Path | str | None = None,
        expected_sha256: str = PINNED_MODEL_SHA256,
        _score_fn: Callable[[str], float] | None = None,
    ) -> None:
        self.engine = engine if engine is not None else _build_engine(mode, threshold)
        self.threshold = threshold
        self.deadline_ms = max(1.0, float(deadline_ms))
        self._score_fn = _score_fn
        self._session: Any = None
        self._np: Any = None
        self._model_sha256: str = ""
        self._load_error: str | None = None
        self._timeouts: int = 0
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=2,
            thread_name_prefix="zasp-onnx",
        )

        if _score_fn is None:
            try:
                resolved = Path(model_path) if model_path is not None else None
                session, verified_sha = create_onnx_session(
                    model_path=resolved,
                    expected_sha256=expected_sha256,
                )
                import numpy as np  # Lazy import paired with onnxruntime.

                self._session = session
                self._np = np
                self._model_sha256 = verified_sha
            except Exception as exc:  # noqa: BLE001 - fail open on load/hash/runtime errors
                self._load_error = str(exc)

    @property
    def is_ready(self) -> bool:
        return self._score_fn is not None or self._session is not None

    @property
    def model_sha256(self) -> str:
        return self._model_sha256

    @property
    def load_error(self) -> str | None:
        return self._load_error

    @property
    def timeouts(self) -> int:
        return self._timeouts

    def _infer_score(self, text: str) -> float:
        if self._score_fn is not None:
            return float(self._score_fn(text))
        vec = extract_feature_list(text)
        arr = self._np.asarray(vec, dtype=self._np.float32).reshape(1, FEATURE_DIM)
        outputs = self._session.run(["probability"], {"features": arr})
        return float(outputs[0][0][0])

    def classify(
        self,
        text: str,
        *,
        direction: str = "input",
        provider: str | None = None,
        model: str | None = None,
        route: str | None = None,
        role: str | None = None,
    ) -> MlClassificationResult:
        """Score `text` within `deadline_ms` and delegate final policy verdict to `zasp-core`."""
        started = time.perf_counter()
        if not text:
            return MlClassificationResult(action="allow", score=0.0, latency_ms=0.0)
        if not self.is_ready:
            return MlClassificationResult(
                action="allow",
                score=0.0,
                latency_ms=(time.perf_counter() - started) * 1000.0,
                error=self._load_error or "classifier_not_ready",
            )

        future = self._executor.submit(self._infer_score, text)
        try:
            score = future.result(timeout=self.deadline_ms / 1000.0)
        except concurrent.futures.TimeoutError:
            self._timeouts += 1
            return MlClassificationResult(
                action="allow",
                score=0.0,
                timed_out=True,
                latency_ms=(time.perf_counter() - started) * 1000.0,
                error="deadline_exceeded",
            )
        except Exception as exc:  # noqa: BLE001 - fail open on inference error
            return MlClassificationResult(
                action="allow",
                score=0.0,
                latency_ms=(time.perf_counter() - started) * 1000.0,
                error=str(exc),
            )

        if not math.isfinite(score):
            return MlClassificationResult(
                action="allow",
                score=0.0,
                latency_ms=(time.perf_counter() - started) * 1000.0,
                error="non_finite_score",
            )

        payload: dict[str, Any] = {
            "score": score,
            "direction": direction,
            "text": text,
            "sink_package": "zasp-firewall-ml",
            "sink_operation": "classify_prompt",
        }
        if self.threshold is not None:
            payload["threshold_override"] = self.threshold
        if provider:
            payload["provider"] = provider
        if model:
            payload["model"] = model
        if route:
            payload["request"] = {"route": route}
        if role:
            payload["actor"] = {"role": role}

        try:
            verdict = json.loads(self.engine.evaluate_ml_score_json(json.dumps(payload)))
        except Exception as exc:  # noqa: BLE001 - fail open
            return MlClassificationResult(
                action="allow",
                score=max(0.0, min(1.0, score)),
                latency_ms=(time.perf_counter() - started) * 1000.0,
                error=str(exc),
            )

        return MlClassificationResult(
            action=str(verdict.get("action", "allow")),
            score=max(0.0, min(1.0, score)),
            rule_id=verdict.get("rule_id"),
            timed_out=False,
            latency_ms=(time.perf_counter() - started) * 1000.0,
        )

    def close(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=True)

    def __enter__(self) -> OnnxPromptInjectionClassifier:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()
