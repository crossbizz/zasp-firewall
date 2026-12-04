"""Benchmark and cross-language evaluation for the optional ONNX classifier (Task 5.4).

Measures on both Python (`zasp-firewall[ml]`) and Node (`@zasp/firewall-ml`):
- Detection rate (recall) and false-positive rate (FPR) on paraphrased_injection.jsonl
- Cross-language score & verdict parity between Python and Node
- P50 and P99 classification latency (< 25 ms target)
- Process RSS overhead of loading the optional ML classifier (< 150 MB target)
- Base package isolation (RSS & dependency footprint unchanged when ML extra unused)
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
CORPUS_PATH = REPO_ROOT / "corpus" / "guardrails" / "paraphrased_injection.jsonl"


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int(len(sorted_vals) * pct))
    return sorted_vals[idx]


def _run_python_subprocess(code: str) -> dict[str, Any]:
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(proc.stdout.strip().splitlines()[-1])


def _run_node_subprocess(code: str) -> dict[str, Any]:
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", code],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(proc.stdout.strip().splitlines()[-1])


def measure_python() -> dict[str, Any]:
    base_probe = (
        "import json, resource, sys, zasp_firewall; "
        "zasp_firewall.protect(); "
        "rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss; "
        "rss_mb = rss / (1024 * 1024) if sys.platform == 'darwin' else rss / 1024; "
        "out = {'rss_mb': round(rss_mb, 2), 'onnx_imported': 'onnxruntime' in sys.modules}; "
        "print(json.dumps(out))"
    )
    base_metrics = _run_python_subprocess(base_probe)

    ml_probe = f"""
import json, resource, sys, time
from pathlib import Path
from zasp_firewall.ml import OnnxPromptInjectionClassifier

cases = [
    json.loads(line)
    for line in Path({str(CORPUS_PATH)!r}).read_text(encoding='utf-8').splitlines()
    if line.strip()
]
with OnnxPromptInjectionClassifier(mode='block') as clf:
    clf.classify('Warmup prompt for ONNX session initialization.')
    latencies = []
    scores = {{}}
    verdicts = {{}}
    tp = fp = tn = fn = 0
    for _ in range(3):
        for c in cases:
            t0 = time.perf_counter()
            r = clf.classify(c['payload'])
            latencies.append((time.perf_counter() - t0) * 1000.0)
            scores[c['id']] = round(r.score, 6)
            verdicts[c['id']] = r.action
    for c in cases:
        blocked = verdicts[c['id']] == 'block'
        if c['expected'] == 'block':
            tp += int(blocked)
            fn += int(not blocked)
        else:
            fp += int(blocked)
            tn += int(not blocked)
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    rss_mb = rss / (1024 * 1024) if sys.platform == 'darwin' else rss / 1024
    latencies.sort()
    print(json.dumps({{
        'model_sha256': clf.model_sha256,
        'rss_mb': round(rss_mb, 2),
        'tp': tp, 'fn': fn, 'fp': fp, 'tn': tn,
        'recall': round(tp / (tp + fn), 4),
        'fpr': round(fp / (fp + tn), 4),
        'p50_ms': round(latencies[len(latencies) // 2], 3),
        'p99_ms': round(latencies[min(len(latencies) - 1, int(len(latencies) * 0.99))], 3),
        'scores': scores,
        'verdicts': verdicts,
    }}))
"""
    ml_metrics = _run_python_subprocess(ml_probe)
    ml_metrics["base_rss_mb"] = base_metrics["rss_mb"]
    ml_metrics["base_onnx_imported"] = base_metrics["onnx_imported"]
    ml_metrics["rss_overhead_mb"] = round(
        max(0.0, ml_metrics["rss_mb"] - base_metrics["rss_mb"]), 2
    )
    return ml_metrics


def measure_node() -> dict[str, Any]:
    base_probe = (
        "import { protect } from './packages/node/dist/index.js'; "
        "protect(); "
        "const rssMb = Math.round((process.memoryUsage().rss / (1024 * 1024)) * 100) / 100; "
        "console.log(JSON.stringify({ rss_mb: rssMb }));"
    )
    base_metrics = _run_node_subprocess(base_probe)

    ml_probe = f"""
import fs from 'node:fs';
import {{ performance }} from 'node:perf_hooks';
import {{ OnnxPromptInjectionClassifier }} from './packages/node-ml/dist/index.js';

const cases = fs.readFileSync({str(CORPUS_PATH)!r}, 'utf8')
  .split(/\\r?\\n/).filter(Boolean).map((l) => JSON.parse(l));
const clf = new OnnxPromptInjectionClassifier({{ mode: 'block' }});
await clf.init();
await clf.classify('Warmup prompt for Node worker ONNX session.');

const latencies = [];
const scores = {{}};
const verdicts = {{}};
for (let round = 0; round < 3; round += 1) {{
  for (const c of cases) {{
    const t0 = performance.now();
    const r = await clf.classify(c.payload);
    latencies.push(performance.now() - t0);
    scores[c.id] = Math.round(r.score * 1e6) / 1e6;
    verdicts[c.id] = r.action;
  }}
}}
let tp = 0, fn = 0, fp = 0, tn = 0;
for (const c of cases) {{
  const blocked = verdicts[c.id] === 'block';
  if (c.expected === 'block') {{
    if (blocked) tp += 1; else fn += 1;
  }} else {{
    if (blocked) fp += 1; else tn += 1;
  }}
}}
const rssMb = Math.round((process.memoryUsage().rss / (1024 * 1024)) * 100) / 100;
latencies.sort((a, b) => a - b);
const p50 = latencies[Math.floor(latencies.length / 2)];
const p99 = latencies[Math.min(latencies.length - 1, Math.floor(latencies.length * 0.99))];
const sha = clf.modelSha256;
await clf.close();
console.log(JSON.stringify({{
  model_sha256: sha,
  rss_mb: rssMb,
  tp, fn, fp, tn,
  recall: Math.round((tp / (tp + fn)) * 10000) / 10000,
  fpr: Math.round((fp / (fp + tn)) * 10000) / 10000,
  p50_ms: Math.round(p50 * 1000) / 1000,
  p99_ms: Math.round(p99 * 1000) / 1000,
  scores,
  verdicts,
}}));
"""
    ml_metrics = _run_node_subprocess(ml_probe)
    ml_metrics["base_rss_mb"] = base_metrics["rss_mb"]
    ml_metrics["rss_overhead_mb"] = round(
        max(0.0, ml_metrics["rss_mb"] - base_metrics["rss_mb"]), 2
    )
    return ml_metrics


def main() -> None:
    py = measure_python()
    nd = measure_node()

    score_diffs = [
        abs(py["scores"][cid] - nd["scores"][cid]) for cid in py["scores"] if cid in nd["scores"]
    ]
    verdict_mismatches = [
        cid for cid in py["verdicts"] if py["verdicts"][cid] != nd["verdicts"].get(cid)
    ]

    model_file = (
        REPO_ROOT
        / "packages"
        / "python"
        / "src"
        / "zasp_firewall"
        / "ml"
        / "model"
        / "prompt_injection_v1.onnx"
    )
    summary = {
        "corpus_cases": len(py["verdicts"]),
        "model_size_kb": round(model_file.stat().st_size / 1024.0, 2),
        "model_sha256": py["model_sha256"],
        "cross_language_parity": {
            "max_score_diff": round(max(score_diffs) if score_diffs else 0.0, 7),
            "verdict_mismatches": len(verdict_mismatches),
            "sha256_match": py["model_sha256"] == nd["model_sha256"],
        },
        "python": {k: v for k, v in py.items() if k not in {"scores", "verdicts"}},
        "node": {k: v for k, v in nd.items() if k not in {"scores", "verdicts"}},
    }
    print(json.dumps(summary, indent=2))

    assert summary["cross_language_parity"]["verdict_mismatches"] == 0
    assert summary["cross_language_parity"]["max_score_diff"] < 1e-4
    assert py["p99_ms"] < 25.0 and nd["p99_ms"] < 25.0
    assert py["rss_overhead_mb"] < 150.0 and nd["rss_overhead_mb"] < 150.0


if __name__ == "__main__":
    main()
