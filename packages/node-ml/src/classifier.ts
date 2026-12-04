import path from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";
import { Worker } from "node:worker_threads";
import { WasmCoreEngine } from "@zasp/firewall";
import { PINNED_MODEL_SHA256, defaultModelPath } from "./model.js";

export const DEFAULT_DEADLINE_MS = 20;
export const ML_RULE_ID = "ml.prompt_injection";

export interface MlClassifierOptions {
  engine?: WasmCoreEngine;
  mode?: "block" | "monitor" | "off";
  threshold?: number;
  deadlineMs?: number;
  modelPath?: string;
  expectedSha256?: string;
  /** Test-only delay inside the worker thread to exercise deadline timeout fail-open. */
  simulatedDelayMs?: number;
}

export interface MlClassifyContext {
  direction?: "input" | "output" | "tool_result";
  provider?: string;
  model?: string;
  route?: string;
  role?: string;
}

export interface MlClassificationResult {
  action: "allow" | "monitor" | "block" | "redact";
  score: number;
  ruleId?: string;
  timedOut: boolean;
  latencyMs: number;
  error?: string;
}

interface PendingJob {
  resolve: (score: number) => void;
  reject: (err: Error) => void;
  timer: NodeJS.Timeout;
}

function buildCoreEngine(mode: "block" | "monitor" | "off", threshold?: number): WasmCoreEngine {
  const enabled = mode !== "off";
  const cfg: Record<string, unknown> = {
    schema: "zasp.firewall.config/v1",
    version: 1,
    enabled,
    kill_switch: !enabled,
    default_mode: mode,
    rules: {
      [ML_RULE_ID]: { mode, failure_mode: "open" },
    },
    reporting: { mode: "metadata_only", heartbeat_seconds: 60 },
  };
  if (
    typeof threshold === "number" &&
    Number.isFinite(threshold) &&
    threshold > 0 &&
    threshold <= 1
  ) {
    cfg["ml_injection_threshold_bps"] = Math.max(
      1,
      Math.min(10_000, Math.round(threshold * 10_000)),
    );
  }
  return new WasmCoreEngine(JSON.stringify(cfg));
}

/**
 * Worker-thread backed offline ONNX prompt-injection classifier.
 * Never blocks the Node.js main event loop; always fails open on errors or deadline timeout.
 */
export class OnnxPromptInjectionClassifier {
  public readonly engine: WasmCoreEngine;
  private readonly ownsEngine: boolean;
  private readonly threshold?: number;
  private readonly deadlineMs: number;
  private readonly worker: Worker;
  private readonly readyPromise: Promise<boolean>;
  private readonly pending = new Map<number, PendingJob>();
  private nextId = 1;
  private ready = false;
  private sha256 = "";
  private initError?: string;
  private timeoutCount = 0;
  private closed = false;

  public constructor(options: MlClassifierOptions = {}) {
    const mode = options.mode ?? "monitor";
    this.ownsEngine = !options.engine;
    this.engine = options.engine ?? buildCoreEngine(mode, options.threshold);
    this.threshold = options.threshold;
    this.deadlineMs = Math.max(1, options.deadlineMs ?? DEFAULT_DEADLINE_MS);

    const here = path.dirname(fileURLToPath(import.meta.url));
    const workerScript = path.resolve(here, "worker.js");
    const modelPath = options.modelPath ?? defaultModelPath();
    const expectedSha256 = options.expectedSha256 ?? PINNED_MODEL_SHA256;

    this.worker = new Worker(workerScript, {
      execArgv: [],
      workerData: {
        modelPath,
        expectedSha256,
        simulatedDelayMs: options.simulatedDelayMs ?? 0,
      },
    });
    this.worker.unref();

    this.readyPromise = new Promise<boolean>((resolve) => {
      const onInit = (msg: { type?: string; sha256?: string; error?: string }) => {
        if (msg.type === "ready") {
          this.ready = true;
          this.sha256 = msg.sha256 ?? "";
          this.worker.off("message", onInit);
          resolve(true);
        } else if (msg.type === "init_error") {
          this.ready = false;
          this.initError = msg.error ?? "worker_init_failed";
          this.worker.off("message", onInit);
          resolve(false);
        }
      };
      this.worker.on("message", onInit);
      this.worker.once("error", (err) => {
        this.ready = false;
        this.initError = err.message;
        resolve(false);
      });
    });

    this.worker.on(
      "message",
      (msg: { type?: string; id?: number; score?: number; error?: string }) => {
        if (typeof msg.id !== "number") {
          return;
        }
        const job = this.pending.get(msg.id);
        if (!job) {
          return;
        }
        clearTimeout(job.timer);
        this.pending.delete(msg.id);
        if (msg.type === "result" && typeof msg.score === "number") {
          job.resolve(msg.score);
        } else {
          job.reject(new Error(msg.error ?? "worker_score_error"));
        }
      },
    );
  }

  public get isReady(): boolean {
    return this.ready;
  }

  public get modelSha256(): string {
    return this.sha256;
  }

  public get loadError(): string | undefined {
    return this.initError;
  }

  public get timeouts(): number {
    return this.timeoutCount;
  }

  public async init(): Promise<boolean> {
    return this.readyPromise;
  }

  public async classify(
    text: string,
    ctx: MlClassifyContext = {},
  ): Promise<MlClassificationResult> {
    const started = performance.now();
    if (!text) {
      return { action: "allow", score: 0, timedOut: false, latencyMs: 0 };
    }
    if (!this.ready) {
      await this.readyPromise;
    }
    if (!this.ready || this.closed) {
      return {
        action: "allow",
        score: 0,
        timedOut: false,
        latencyMs: performance.now() - started,
        error: this.initError ?? "classifier_not_ready",
      };
    }

    let score: number;
    try {
      score = await this.scoreInWorker(text);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const timedOut = msg === "deadline_exceeded";
      if (timedOut) {
        this.timeoutCount += 1;
      }
      return {
        action: "allow",
        score: 0,
        timedOut,
        latencyMs: performance.now() - started,
        error: msg,
      };
    }

    if (!Number.isFinite(score)) {
      return {
        action: "allow",
        score: 0,
        timedOut: false,
        latencyMs: performance.now() - started,
        error: "non_finite_score",
      };
    }

    try {
      const verdict = this.engine.evaluateMlScore({
        score,
        threshold_override: this.threshold,
        direction: ctx.direction ?? "input",
        text,
        sink_package: "@zasp/firewall-ml",
        sink_operation: "classify_prompt",
        provider: ctx.provider,
        model: ctx.model,
        request: ctx.route ? { route: ctx.route } : undefined,
        actor: ctx.role ? { role: ctx.role } : undefined,
      });
      return {
        action: verdict.action,
        score: Math.max(0, Math.min(1, score)),
        ruleId: verdict.rule_id,
        timedOut: false,
        latencyMs: performance.now() - started,
      };
    } catch (err) {
      return {
        action: "allow",
        score: Math.max(0, Math.min(1, score)),
        timedOut: false,
        latencyMs: performance.now() - started,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }

  private scoreInWorker(text: string): Promise<number> {
    const id = this.nextId++;
    return new Promise<number>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error("deadline_exceeded"));
      }, this.deadlineMs);
      timer.unref();
      this.pending.set(id, { resolve, reject, timer });
      this.worker.postMessage({ type: "score", id, text });
    });
  }

  public async close(): Promise<void> {
    if (this.closed) {
      return;
    }
    this.closed = true;
    for (const [id, job] of this.pending.entries()) {
      clearTimeout(job.timer);
      job.reject(new Error("classifier_closed"));
      this.pending.delete(id);
    }
    await this.worker.terminate();
    if (this.ownsEngine) {
      this.engine.free();
    }
  }
}
