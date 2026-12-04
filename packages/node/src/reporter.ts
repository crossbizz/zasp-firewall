import { logSafe } from "./config.js";
import type { Exporter } from "./exporters/index.js";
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
  heartbeatIntervalMs?: number;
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

function envHeartbeatIntervalMs(fallbackMs: number): number {
  const raw = process.env.ZASP_HEARTBEAT_INTERVAL_MS?.trim();
  if (!raw) {
    return fallbackMs;
  }
  const parsed = Number.parseFloat(raw);
  if (Number.isFinite(parsed) && parsed > 0) {
    return Math.max(50, Math.min(parsed, 3_600_000));
  }
  return fallbackMs;
}

export class EventReporter {
  private readonly runtime: FirewallRuntime;
  private readonly flushIntervalMs: number;
  private readonly heartbeatIntervalOverrideMs: number | undefined;
  private readonly timeoutMs: number;
  private readonly baseBackoffMs: number;
  private readonly maxBackoffMs: number;
  private readonly maxPendingBatches: number;
  private readonly pending: CoreEventBatch[] = [];
  private timer: ReturnType<typeof setTimeout> | undefined;
  private running = false;
  private activeFlush: Promise<boolean> | undefined;
  private consecutiveFailures = 0;
  private nextAllowedAt = 0;
  private lastHeartbeatAt = 0;
  private reporterDroppedEvents = 0;

  constructor(runtime: FirewallRuntime, options: EventReporterOptions = {}) {
    this.runtime = runtime;
    this.flushIntervalMs =
      options.flushIntervalMs ?? envFlushIntervalMs(DEFAULT_FLUSH_INTERVAL_MS);
    this.heartbeatIntervalOverrideMs = options.heartbeatIntervalMs;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.baseBackoffMs = options.baseBackoffMs ?? DEFAULT_BASE_BACKOFF_MS;
    this.maxBackoffMs = options.maxBackoffMs ?? DEFAULT_MAX_BACKOFF_MS;
    this.maxPendingBatches = options.maxPendingBatches ?? DEFAULT_MAX_PENDING_BATCHES;
  }

  public get droppedEvents(): number {
    return this.reporterDroppedEvents;
  }

  private activeExporter(timeoutMsOverride?: number): Exporter | undefined {
    const effectiveMs =
      timeoutMsOverride !== undefined ? Math.max(50, timeoutMsOverride) : this.timeoutMs;
    return this.runtime.getExporter(effectiveMs);
  }

  private effectiveHeartbeatIntervalMs(): number {
    if (this.heartbeatIntervalOverrideMs !== undefined) {
      return Math.max(50, this.heartbeatIntervalOverrideMs);
    }
    return envHeartbeatIntervalMs(Math.max(5, this.runtime.heartbeatSeconds) * 1000);
  }

  public isConfigured(): boolean {
    return this.activeExporter() !== undefined;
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
    this.activeExporter()?.close();
  }

  public async shutdown(timeoutMs = 500): Promise<boolean> {
    this.running = false;
    if (this.timer !== undefined) {
      clearTimeout(this.timer);
      this.timer = undefined;
    }
    if (!this.isConfigured()) {
      return false;
    }
    const budgetMs = Math.max(20, Math.min(timeoutMs, 30_000));
    const raceMs = Math.max(15, budgetMs - 30);
    let timerId: ReturnType<typeof setTimeout> | undefined;
    try {
      const timeoutPromise = new Promise<boolean>((resolve) => {
        timerId = setTimeout(() => resolve(false), raceMs);
        timerId.unref?.();
      });
      const flushPromise = this.drainAndSend(raceMs).catch(() => false);
      return await Promise.race([flushPromise, timeoutPromise]);
    } finally {
      if (timerId !== undefined) {
        clearTimeout(timerId);
      }
      this.activeExporter()?.close();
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

  private async drainAndSend(timeoutMsOverride?: number): Promise<boolean> {
    const exporter = this.activeExporter(timeoutMsOverride);
    if (!exporter) {
      return false;
    }
    let sentAny = false;
    let hitRetry = false;
    while (true) {
      const batch = this.nextBatch();
      if (!batch) {
        break;
      }
      const outcome = await exporter.exportEvents(batch);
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
      // Non-retryable 4xx: count dropped events and continue draining.
      if (Array.isArray(batch.events)) {
        this.reporterDroppedEvents += batch.events.length;
      }
    }
    if (this.runtime.discovery.hasDirtyChanges()) {
      if ((await this.flushInventory()) && !hitRetry) {
        sentAny = true;
      }
    }
    return sentAny && !hitRetry;
  }

  public async flushHeartbeat(): Promise<boolean> {
    const exporter = this.activeExporter();
    if (!exporter) {
      return false;
    }
    const payload = this.runtime.buildHeartbeatPayload();
    const outcome = await exporter.exportHeartbeat(payload);
    if (outcome.status === "ok") {
      this.lastHeartbeatAt = Date.now();
      return true;
    }
    return false;
  }

  public async flushInventory(): Promise<boolean> {
    const exporter = this.activeExporter();
    if (!exporter) {
      return false;
    }
    const payload = this.runtime.buildInventoryPayload();
    const outcome = await exporter.exportInventory(payload);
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
      const hbInterval = this.effectiveHeartbeatIntervalMs();
      if (this.lastHeartbeatAt === 0 || Date.now() - this.lastHeartbeatAt >= hbInterval) {
        await this.flushHeartbeat();
      }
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
      const evicted = this.pending.pop();
      if (evicted && Array.isArray(evicted.events)) {
        this.reporterDroppedEvents += evicted.events.length;
      }
    }
    this.pending.unshift(batch);
  }

  private computeBackoffMs(retryAfterMs?: number): number {
    this.consecutiveFailures += 1;
    if (retryAfterMs !== undefined) {
      return Math.min(retryAfterMs, this.maxBackoffMs);
    }
    const exp = this.baseBackoffMs * 2 ** (this.consecutiveFailures - 1);
    const capped = Math.min(this.maxBackoffMs, exp);
    const jitter = 0.75 + Math.random() * 0.5;
    return capped * jitter;
  }
}
