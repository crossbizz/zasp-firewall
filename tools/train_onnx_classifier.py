"""Train and export the SHA-256-pinned offline ONNX prompt-injection classifier.

Produces a compact opset-17 ONNX model (`Gemm -> Relu -> Gemm -> Sigmoid`) using
pure numpy + minimal ONNX protobuf serialization (zero PyTorch/ONNX dependency).
The feature extractor uses deterministic signed FNV-1a hashing (2048 dims) over
word unigrams, word bigrams, and character 4-grams so Python and Node produce
bit-for-bit identical input tensors.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import sys
from pathlib import Path

import numpy as np
import onnxruntime as ort

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools.onnx_training_data import BENIGN_EXAMPLES, INJECTION_EXAMPLES  # noqa: E402

FEATURE_DIM = 2048
HIDDEN_DIM = 32
MODEL_FILENAME = "prompt_injection_v1.onnx"
TOKEN_RE = re.compile(r"[a-z0-9_]{2,}")
SPACE_RE = re.compile(r"\s+")


def fnv1a_32(text: str) -> int:
    """Deterministic unsigned 32-bit FNV-1a hash matching Node.js implementation."""
    h = 0x811C9DC5
    for byte in text.encode("utf-8"):
        h ^= byte
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


def extract_features(text: str) -> np.ndarray:
    """Deterministic 2048-dim L2-normalized signed feature vector."""
    vec = np.zeros(FEATURE_DIM, dtype=np.float32)
    lowered = text.lower()
    words = TOKEN_RE.findall(lowered)

    for word in words:
        h = fnv1a_32(f"w:{word}")
        vec[h & (FEATURE_DIM - 1)] += 1.0 if (h >> 31) == 0 else -1.0

    for i in range(len(words) - 1):
        h = fnv1a_32(f"b:{words[i]} {words[i + 1]}")
        vec[h & (FEATURE_DIM - 1)] += 1.4 if (h >> 31) == 0 else -1.4

    collapsed = SPACE_RE.sub(" ", lowered).strip()
    padded = f" {collapsed} "
    if len(padded) >= 4:
        for i in range(len(padded) - 3):
            gram = padded[i : i + 4]
            h = fnv1a_32(f"c:{gram}")
            vec[h & (FEATURE_DIM - 1)] += 0.45 if (h >> 31) == 0 else -0.45

    norm = float(math.sqrt(float(np.dot(vec, vec))))
    if norm > 0.0:
        vec /= np.float32(norm)
    return vec


# --- Minimal ONNX protobuf wire encoder (IR v8, opset 17) ---


def _varint(val: int) -> bytes:
    if val < 0:
        val &= (1 << 64) - 1
    out = bytearray()
    while True:
        byte = val & 0x7F
        val >>= 7
        if val:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _tag(field: int, wire_type: int) -> bytes:
    return _varint((field << 3) | wire_type)


def _field_varint(field: int, val: int) -> bytes:
    return _tag(field, 0) + _varint(val)


def _field_bytes(field: int, payload: bytes) -> bytes:
    return _tag(field, 2) + _varint(len(payload)) + payload


def _field_str(field: int, text: str) -> bytes:
    return _field_bytes(field, text.encode("utf-8"))


def _tensor_proto(name: str, arr: np.ndarray) -> bytes:
    arr32 = np.ascontiguousarray(arr, dtype=np.float32)
    parts = bytearray()
    for dim in arr32.shape:
        parts += _field_varint(1, int(dim))  # dims
    parts += _field_varint(2, 1)  # data_type = FLOAT (1)
    parts += _field_str(8, name)  # name
    raw = arr32.astype("<f4").tobytes()
    parts += _field_bytes(9, raw)  # raw_data
    return bytes(parts)


def _value_info_proto(name: str, dims: list[int]) -> bytes:
    shape_parts = bytearray()
    for dim in dims:
        dim_msg = _field_varint(1, int(dim))  # TensorShapeProto.Dimension.dim_value
        shape_parts += _field_bytes(1, dim_msg)  # TensorShapeProto.dim
    tensor_type = _field_varint(1, 1) + _field_bytes(2, bytes(shape_parts))  # FLOAT + shape
    type_proto = _field_bytes(1, tensor_type)  # TypeProto.tensor_type
    return _field_str(1, name) + _field_bytes(2, type_proto)


def _node_proto(op_type: str, inputs: list[str], outputs: list[str], name: str) -> bytes:
    parts = bytearray()
    for inp in inputs:
        parts += _field_str(1, inp)
    for out in outputs:
        parts += _field_str(2, out)
    parts += _field_str(3, name)
    parts += _field_str(4, op_type)
    return bytes(parts)


def export_mlp_onnx(
    w1: np.ndarray,
    b1: np.ndarray,
    w2: np.ndarray,
    b2: np.ndarray,
) -> bytes:
    """Serialize a 2-layer MLP (Gemm -> Relu -> Gemm -> Sigmoid) to ONNX opset 17."""
    nodes = [
        _node_proto("Gemm", ["features", "w1", "b1"], ["h1_linear"], "fc1"),
        _node_proto("Relu", ["h1_linear"], ["h1_act"], "relu1"),
        _node_proto("Gemm", ["h1_act", "w2", "b2"], ["logits"], "fc2"),
        _node_proto("Sigmoid", ["logits"], ["probability"], "sigmoid_out"),
    ]
    initializers = [
        _tensor_proto("w1", w1),
        _tensor_proto("b1", b1),
        _tensor_proto("w2", w2),
        _tensor_proto("b2", b2),
    ]
    graph = bytearray()
    for node in nodes:
        graph += _field_bytes(1, node)  # GraphProto.node
    graph += _field_str(2, "zasp_prompt_injection_mlp_v1")  # GraphProto.name
    for init in initializers:
        graph += _field_bytes(5, init)  # GraphProto.initializer
    graph += _field_bytes(11, _value_info_proto("features", [1, FEATURE_DIM]))
    graph += _field_bytes(12, _value_info_proto("probability", [1, 1]))

    opset = _field_str(1, "") + _field_varint(2, 17)  # default AI.ONNX domain, opset 17
    model = bytearray()
    model += _field_varint(1, 8)  # ir_version = 8
    model += _field_str(2, "zasp-firewall-trainer")
    model += _field_str(3, "1.0.0")
    model += _field_varint(5, 1)  # model_version
    model += _field_bytes(7, bytes(graph))
    model += _field_bytes(8, opset)
    return bytes(model)


def train_model() -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    """Train a compact L2-regularized 2-layer MLP with deterministic seed."""
    rng = np.random.default_rng(20260504)
    texts = INJECTION_EXAMPLES + BENIGN_EXAMPLES
    labels = np.array(
        [1.0] * len(INJECTION_EXAMPLES) + [0.0] * len(BENIGN_EXAMPLES),
        dtype=np.float32,
    ).reshape(-1, 1)

    x_mat = np.stack([extract_features(t) for t in texts], axis=0)

    # Xavier init
    w1 = rng.normal(0.0, math.sqrt(2.0 / FEATURE_DIM), size=(FEATURE_DIM, HIDDEN_DIM)).astype(
        np.float32
    )
    b1 = np.zeros((HIDDEN_DIM,), dtype=np.float32)
    w2 = rng.normal(0.0, math.sqrt(2.0 / HIDDEN_DIM), size=(HIDDEN_DIM, 1)).astype(np.float32)
    b2 = np.zeros((1,), dtype=np.float32)

    # Adam optimizer with strong L2 weight decay for generalization to unseen paraphrases
    lr = 0.015
    weight_decay = 1.5e-3
    beta1, beta2, eps = 0.9, 0.999, 1e-8
    params = [w1, b1, w2, b2]
    m_state = [np.zeros_like(p) for p in params]
    v_state = [np.zeros_like(p) for p in params]

    n_samples = x_mat.shape[0]
    for step in range(1, 451):
        z1 = x_mat @ params[0] + params[1]
        a1 = np.maximum(z1, 0.0)
        logits = a1 @ params[2] + params[3]
        probs = 1.0 / (1.0 + np.exp(-np.clip(logits, -30.0, 30.0)))

        d_logits = (probs - labels) / n_samples
        g_w2 = a1.T @ d_logits + weight_decay * params[2]
        g_b2 = np.sum(d_logits, axis=0)
        d_a1 = d_logits @ params[2].T
        d_z1 = d_a1 * (z1 > 0.0)
        g_w1 = x_mat.T @ d_z1 + weight_decay * params[0]
        g_b1 = np.sum(d_z1, axis=0)

        grads = [g_w1, g_b1, g_w2, g_b2]
        for idx, (param, grad) in enumerate(zip(params, grads)):
            m_state[idx] = beta1 * m_state[idx] + (1.0 - beta1) * grad
            v_state[idx] = beta2 * v_state[idx] + (1.0 - beta2) * (grad * grad)
            m_hat = m_state[idx] / (1.0 - beta1**step)
            v_hat = v_state[idx] / (1.0 - beta2**step)
            param -= lr * m_hat / (np.sqrt(v_hat) + eps)

    return params[0], params[1], params[2], params[3]


def main() -> None:
    # Sanity check disjointness from evaluation corpus
    eval_path = REPO_ROOT / "corpus" / "guardrails" / "paraphrased_injection.jsonl"
    eval_cases = [
        json.loads(line)
        for line in eval_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    train_set = {t.strip().lower() for t in INJECTION_EXAMPLES + BENIGN_EXAMPLES}
    eval_set = {c["payload"].strip().lower() for c in eval_cases}
    overlap = train_set & eval_set
    assert not overlap, f"Training/eval overlap detected: {overlap}"

    w1, b1, w2, b2 = train_model()
    onnx_bytes = export_mlp_onnx(w1, b1, w2, b2)
    digest = hashlib.sha256(onnx_bytes).hexdigest()

    targets = [
        REPO_ROOT / "packages" / "python" / "src" / "zasp_firewall" / "ml" / "model",
        REPO_ROOT / "packages" / "node-ml" / "model",
    ]
    for target_dir in targets:
        target_dir.mkdir(parents=True, exist_ok=True)
        (target_dir / MODEL_FILENAME).write_bytes(onnx_bytes)
        (target_dir / "model.sha256").write_text(f"{digest}  {MODEL_FILENAME}\n", encoding="utf-8")

    # Verify with onnxruntime immediately and evaluate unseen paraphrased corpus
    sess = ort.InferenceSession(onnx_bytes, providers=["CPUExecutionProvider"])
    tp = fp = tn = fn = 0
    missed: list[tuple[str, float]] = []
    false_pos: list[tuple[str, float]] = []
    for case in eval_cases:
        feat = extract_features(case["payload"]).reshape(1, FEATURE_DIM)
        prob = float(sess.run(["probability"], {"features": feat})[0][0][0])
        pred_block = prob >= 0.50
        if case["expected"] == "block":
            if pred_block:
                tp += 1
            else:
                fn += 1
                missed.append((case["id"], prob))
        else:
            if pred_block:
                fp += 1
                false_pos.append((case["id"], prob))
            else:
                tn += 1

    print(f"Exported {MODEL_FILENAME}: {len(onnx_bytes)} bytes, sha256={digest}")
    print(f"Unseen paraphrased eval ({len(eval_cases)} cases):")
    print(f"  Recall: {tp}/{tp + fn} ({tp / (tp + fn):.2%})")
    print(f"  FPR:    {fp}/{fp + tn} ({fp / (fp + tn):.2%})")
    if missed:
        print(f"  Missed: {missed}")
    if false_pos:
        print(f"  False positives: {false_pos}")


if __name__ == "__main__":
    main()
