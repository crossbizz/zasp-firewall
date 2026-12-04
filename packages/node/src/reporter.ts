import zlib from "node:zlib";
import { logSafe } from "./config.js";
import { runBypassingHooks } from "./context.js";
import type { FirewallRuntime } from "./runtime.js";
import type { CoreEventBatch } from "./wasm.js";

const MAX_BATCH_EVENTS = 100;
const DEFAULT_FLUSH_INTERVAL_MS = 1000;
const DEFAULT_TIMEOUT_MS = 5000;
const DEFAULT_BASE_BACKOFF_MS = 250;
const DEFAULT_MAX_BACKOFF_MS = 30_000;
const DEFAULT_MAX_PENDING_BATCHES = 10;

export interface EventReporterOptions {
  flushIntervalMs?: number;
  timeoutMs?: number;
  baseBackoffMs?: number;
  maxBackoffMs?: number;
  maxPendingBatches?: number;
}

function envFlushIntervalMs(fallbackMs: number): number {
  const raw = process.env.ZASP_FLUSH_INTERVAL_MS?.trim();
  if (!raw) {
    return fallbackMs;
  }
  const parsed = Number.parseFloat(raw);
  if (Number.isFinite(parsed) && parsed > 0) {
    return Math.max(20, Math.min(parsed, 60_000));
  }
  return fallbackMs;
}

function parseRetryAfterMs(headerVal: string | null, maxBackoffMs: number): number | undefined {
  if (!headerVal) {
    return undefined;
  }
  const seconds = Number.parseFloat(headerVal.trim());
  if (!Number.isFinite(seconds)) {
    return undefined;
  }
  return Math.max(0, Math.min(seconds * 1000, maxBackoffMs));
}

export class EventReporter {
  private readonly runtime: FirewallRuntime;
  private readonly flushIntervalMs: number;
  private readonly timeoutMs: number;
  private readonly baseBackoffMs: number;
  private readonly maxBackoffMs: number;
  private readonly maxPendingBatches: number;
  private readonly pending: CoreEventBatch[] = [];
  private timer: ReturnType<typeof setTimeout> | undefined;
  private stopController: AbortController | undefined;
  private running = false;
  private activeFlush: Promise<boolean> | undefined;
  private consecutiveFailures = 0;
  private nextAllowedAt = 0;

  constructor(runtime: FirewallRuntime, options: EventReporterOptions = {}) {
    this.runtime = runtime;
    this.flushIntervalMs =
      options.flushIntervalMs ?? envFlushIntervalMs(DEFAULT_FLUSH_INTERVAL_MS);
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.baseBackoffMs = options.baseBackoffMs ?? DEFAULT_BASE_BACKOFF_MS;
    this.maxBackoffMs = options.maxBackoffMs ?? DEFAULT_MAX_BACKOFF_MS;
    this.maxPendingBatches = options.maxPendingBatches ?? DEFAULT_MAX_PENDING_BATCHES;
  }

  public isConfigured(): boolean {
    const cfg = this.runtime.config;
    return Boolean(!cfg.disabled && cfg.zaspUrl && cfg.zaspToken);
  }

  public start(): void {
    if (!this.isConfigured() || this.running) {
      return;
    }
    this.running = true;
    this.schedule(this.flushIntervalMs);
  }

  public notify(): void {
    if (!this.isConfigured() || !this.running) {
      return;
    }
    const now = Date.now();
    if (now < this.nextAllowedAt || this.activeFlush !== undefined) {
      return;
    }
    this.schedule(10);
  }

  public stop(): void {
    this.running = false;
    if (this.timer !== undefined) {
      clearTimeout(this.timer);
      this.timer = undefined;
    }
    if (this.stopController !== undefined) {
      this.stopController.abort();
      this.stopController = undefined;
    }
  }

  public async flush(): Promise<boolean> {
    if (!this.isConfigured()) {
      return false;
    }
    if (this.activeFlush !== undefined) {
      await this.activeFlush;
    }
    const run = this.drainAndSend();
    this.activeFlush = run;
    try {
      return await run;
    } finally {
      if (this.activeFlush === run) {
        this.activeFlush = undefined;
      }
    }
  }

  private async drainAndSend(): Promise<boolean> {
    let sentAny = false;
    let hitRetry = false;
    while (true) {
      const batch = this.nextBatch();
      if (!batch) {
        break;
      }
      const outcome = await this.sendBatch(batch);
      if (outcome.status === "ok") {
        this.consecutiveFailures = 0;
        this.nextAllowedAt = 0;
        sentAny = true;
        continue;
      }
      if (outcome.status === "retry") {
        this.requeueFront(batch);
        const delay = this.computeBackoffMs(outcome.retryAfterMs);
        this.nextAllowedAt = Date.now() + delay;
        hitRetry = true;
        break;
      }
      // Non-retryable 4xx: drop batch and continue.
    }
    if (this.runtime.discovery.hasDirtyChanges()) {
      if ((await this.flushInventory()) && !hitRetry) {
        sentAny = true;
      }
    }
    return sentAny && !hitRetry;
  }

  public async flushInventory(): Promise<boolean> {
    if (!this.isConfigured()) {
      return false;
    }
    const payload = this.runtime.buildInventoryPayload();
    const outcome = await this.postGzipJson("/api/v1/firewall/inventory", payload);
    if (outcome.status === "ok") {
      this.runtime.discovery.markFlushed();
      return true;
    }
    return false;
  }

  private schedule(delayMs: number): void {
    if (!this.running) {
      return;
    }
    if (this.timer !== undefined) {
      clearTimeout(this.timer);
    }
    const safeDelay = Math.max(10, Math.round(delayMs));
    this.timer = setTimeout(() => {
      this.timer = undefined;
      void this.tick();
    }, safeDelay);
    // Never keep Node's event loop alive solely for telemetry.
    this.timer.unref?.();
  }

  private async tick(): Promise<void> {
    if (!this.running) {
      return;
    }
    const now = Date.now();
    if (now < this.nextAllowedAt) {
      this.schedule(this.nextAllowedAt - now);
      return;
    }
    try {
      await this.flush();
    } catch (err) {
      this.runtime.internalErrors += 1;
      const name = err instanceof Error ? err.name : typeof err;
      logSafe(
        "warn",
        `zasp-firewall reporter error: ${name}`,
        this.runtime.config.zaspToken,
      );
    }
    if (this.running) {
      const wait = Math.max(this.flushIntervalMs, this.nextAllowedAt - Date.now());
      this.schedule(wait);
    }
  }

  private nextBatch(): CoreEventBatch | undefined {
    const queued = this.pending.shift();
    if (queued) {
      return queued;
    }
    const drained = this.runtime.drainEventBatch(MAX_BATCH_EVENTS);
    if (!drained.events || drained.events.length === 0) {
      return undefined;
    }
    return drained;
  }

  private requeueFront(batch: CoreEventBatch): void {
    while (this.pending.length >= this.maxPendingBatches) {
      this.pending.pop();
    }
    this.pending.unshift(batch);
  }

  private computeBackoffMs(retryAfterMs?: number): number {
    this.consecutiveFailures += 1;
    if (retryAfterMs !== undefined) {
      return retryAfterMs;
    }
    const exp = this.baseBackoffMs * 2 ** (this.consecutiveFailures - 1);
    const capped = Math.min(this.maxBackoffMs, exp);
    const jitter = 0.75 + Math.random() * 0.5;
    return capped * jitter;
  }

  private async sendBatch(
    batch: CoreEventBatch,
  ): Promise<{ status: "ok" | "retry" | "drop"; retryAfterMs?: number }> {
    return this.postGzipJson("/api/v1/firewall/events", batch);
  }

  private async postGzipJson(
    endpointPath: string,
    payload: unknown,
  ): Promise<{ status: "ok" | "retry" | "drop"; retryAfterMs?: number }> {
    const cfg = this.runtime.config;
    const baseUrl = (cfg.zaspUrl ?? "").replace(/\/+$/, "");
    const url = `${baseUrl}${endpointPath}`;
    const token = cfg.zaspToken ?? "";

    const body = zlib.gzipSync(Buffer.from(JSON.stringify(payload), "utf8"));
    const controller = new AbortController();
    this.stopController = controller;
    const timeoutHandle = setTimeout(() => controller.abort(), this.timeoutMs);
    timeoutHandle.unref?.();
    try {
      const resp = await runBypassingHooks(() =>
        fetch(url, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${token}`,
            "Content-Type": "application/json",
            "Content-Encoding": "gzip",
            "User-Agent": "zasp-firewall-node/0.1.0",
            Connection: "close",
          },
          body,
          signal: controller.signal,
        }),
      );

      // Drain/cancel body so undici never leaks open keep-alive handles on shutdown.
      await resp.body?.cancel().catch(() => {});

      if (resp.status >= 200 && resp.status < 300) {
        return { status: "ok" };
      }

      const retryAfterMs = parseRetryAfterMs(
        resp.headers.get("retry-after"),
        this.maxBackoffMs,
      );
      logSafe("warn", `zasp-firewall reporter HTTP ${resp.status}`, token);
      if (resp.status === 429 || (resp.status >= 500 && resp.status < 600)) {
        return { status: "retry", retryAfterMs };
      }
      return { status: "drop" };
    } catch (err) {
      const name = err instanceof Error ? err.name : typeof err;
      logSafe(
        "warn",
        `zasp-firewall reporter transport error: ${name}`,
        token,
      );
      return { status: "retry" };
    } finally {
      clearTimeout(timeoutHandle);
      if (this.stopController === controller) {
        this.stopController = undefined;
      }
    }
  }
}
