"""Optional ML prompt-injection classifier (`zasp-firewall[ml]`)."""

from __future__ import annotations

from .classifier import (
    DEFAULT_DEADLINE_MS,
    ML_RULE_ID,
    MlClassificationResult,
    OnnxPromptInjectionClassifier,
)
from .features import FEATURE_DIM, extract_feature_list, fnv1a_32
from .model_loader import (
    MODEL_FILENAME,
    PINNED_MODEL_SHA256,
    default_model_path,
    verify_model_sha256,
)

__all__ = [
    "DEFAULT_DEADLINE_MS",
    "FEATURE_DIM",
    "ML_RULE_ID",
    "MODEL_FILENAME",
    "MlClassificationResult",
    "OnnxPromptInjectionClassifier",
    "PINNED_MODEL_SHA256",
    "default_model_path",
    "extract_feature_list",
    "fnv1a_32",
    "verify_model_sha256",
]
