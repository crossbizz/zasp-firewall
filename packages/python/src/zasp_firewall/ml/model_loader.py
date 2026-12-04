"""Offline SHA-256-verified ONNX model loader for `zasp-firewall[ml]`."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

MODEL_FILENAME = "prompt_injection_v1.onnx"
PINNED_MODEL_SHA256 = "f55f1df24d1b1575f3dbe99fe59ea32c3118bc39ca31836dabb68d3126729ead"


def default_model_path() -> Path:
    """Return the path to the bundled offline ONNX model artifact."""
    return Path(__file__).resolve().parent / "model" / MODEL_FILENAME


def verify_model_sha256(model_path: Path, expected_sha256: str) -> bytes:
    """Read local ONNX model bytes and verify exact SHA-256 digest before loading."""
    if not model_path.is_file():
        raise FileNotFoundError(f"ONNX model file not found: {model_path}")
    raw = model_path.read_bytes()
    actual = hashlib.sha256(raw).hexdigest().lower()
    expected = expected_sha256.strip().lower()
    if actual != expected:
        raise ValueError(f"ONNX model SHA256 mismatch: expected {expected}, got {actual}")
    return raw


def create_onnx_session(
    model_path: Path | None = None,
    expected_sha256: str = PINNED_MODEL_SHA256,
) -> tuple[Any, str]:
    """Verify SHA-256 and create an offline CPU `onnxruntime.InferenceSession`."""
    resolved = model_path or default_model_path()
    model_bytes = verify_model_sha256(resolved, expected_sha256)

    import onnxruntime as ort  # Lazy import so base package never loads onnxruntime.

    opts = ort.SessionOptions()
    opts.intra_op_num_threads = 1
    opts.inter_op_num_threads = 1
    opts.enable_mem_pattern = True
    opts.enable_cpu_mem_arena = True
    session = ort.InferenceSession(
        model_bytes,
        sess_options=opts,
        providers=["CPUExecutionProvider"],
    )
    return session, expected_sha256.strip().lower()
