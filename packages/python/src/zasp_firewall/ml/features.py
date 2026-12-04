"""Deterministic cross-language feature extraction for the ONNX prompt-injection model.

Matches `packages/node-ml/src/features.ts` bit-for-bit using unsigned 32-bit FNV-1a
signed feature hashing over word unigrams, word bigrams, and character 4-grams.
"""

from __future__ import annotations

import math
import re

FEATURE_DIM = 2048
_TOKEN_RE = re.compile(r"[a-z0-9_]{2,}")
_SPACE_RE = re.compile(r"\s+")


def fnv1a_32(text: str) -> int:
    """Compute unsigned 32-bit FNV-1a hash of UTF-8 text."""
    h = 0x811C9DC5
    for byte in text.encode("utf-8"):
        h ^= byte
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


def extract_feature_list(text: str) -> list[float]:
    """Return a 2048-element L2-normalized float feature vector."""
    vec = [0.0] * FEATURE_DIM
    lowered = text.lower()
    words = _TOKEN_RE.findall(lowered)

    mask = FEATURE_DIM - 1
    for word in words:
        h = fnv1a_32(f"w:{word}")
        vec[h & mask] += 1.0 if (h >> 31) == 0 else -1.0

    for i in range(len(words) - 1):
        h = fnv1a_32(f"b:{words[i]} {words[i + 1]}")
        vec[h & mask] += 1.4 if (h >> 31) == 0 else -1.4

    collapsed = _SPACE_RE.sub(" ", lowered).strip()
    padded = f" {collapsed} "
    if len(padded) >= 4:
        for i in range(len(padded) - 3):
            gram = padded[i : i + 4]
            h = fnv1a_32(f"c:{gram}")
            vec[h & mask] += 0.45 if (h >> 31) == 0 else -0.45

    sq_sum = 0.0
    for val in vec:
        sq_sum += val * val
    if sq_sum > 0.0:
        inv_norm = 1.0 / math.sqrt(sq_sum)
        for i in range(FEATURE_DIM):
            vec[i] *= inv_norm
    return vec
