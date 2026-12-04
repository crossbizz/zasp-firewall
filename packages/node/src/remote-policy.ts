import { logSafe } from "./config.js";
import { runBypassingHooks } from "./context.js";
import type { FirewallRuntime } from "./runtime.js";

export const DEFAULT_REMOTE_POLL_INTERVAL_MS = 30_000;
export const DEFAULT_REMOTE_POLL_TIMEOUT_MS = 5_000;
export const DEFAULT_REMOTE_MAX_BACKOFF_MS = 60_000;

export interface RemotePolicyPollerOptions {
  baseUrl: string;
  token: string;
  intervalMs?: number;
  timeoutMs?: number;
  maxBackoffMs?: number;
}

export interface RemotePollResult {
  status: "applied" | "not_modified" | "error";
  httpStatus?: number;
  etag?: string;
  retryAfterMs?: number;
  error?: string;
}

function parseRetryAfterMs(headerVal: string | null, maxBackoffMs: number): number | undefined {
  if (!headerVal) {
    return undefined;
  }
  const secs = Number.parseFloat(headerVal.trim());
  if (!Number.isFinite(secs) || secs < 0) {
    return undefined;
  }
  return Math.min(Math.round(secs * 1000), maxBackoffMs);
}

/**
 * Opt-in background poller for `GET /api/v1/firewall/config` with `ETag` and `304 Not Modified`.
 * Never blocks process exit (`.unref()` timer) and keeps previous valid policy on any failure.
 */
export class RemotePolicyPoller {
  private readonly runtime: FirewallRuntime;
  private readonly baseUrl: string;
  private readonly token: string;
  private readonly intervalMs: number;
  private readonly timeoutMs: number;
  private readonly maxBackoffMs: number;
  private etag: string | undefined;
  private consecutiveFailures = 0;
  private running = false;
  private timer: NodeJS.Timeout | undefined;
  private activeAbort: AbortController | undefined;

  constructor(runtime: FirewallRuntime, options: RemotePolicyPollerOptions) {
    this.runtime = runtime;
    this.baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.token = options.token;
    this.intervalMs = Math.max(20, options.intervalMs ?? DEFAULT_REMOTE_POLL_INTERVAL_MS);
    this.timeoutMs = Math.max(100, options.timeoutMs ?? DEFAULT_REMOTE_POLL_TIMEOUT_MS);
    this.maxBackoffMs = Math.max(
      this.intervalMs,
      options.maxBackoffMs ?? DEFAULT_REMOTE_MAX_BACKOFF_MS,
    );
  }

  public get currentEtag(): string | undefined {
    return this.etag;
  }

  public start(): void {
    if (this.running) {
      return;
    }
    this.running = true;
    this.scheduleNext(0);
  }

  public stop(): void {
    this.running = false;
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = undefined;
    }
    if (this.activeAbort) {
      try {
        this.activeAbort.abort();
      } catch {
        // Ignore abort races during shutdown.
      }
      this.activeAbort = undefined;
    }
  }

  private scheduleNext(delayMs: number): void {
    if (!this.running) {
      return;
    }
    if (this.timer) {
      clearTimeout(this.timer);
    }
    this.timer = setTimeout(() => {
      this.timer = undefined;
      void this.tick();
    }, Math.max(0, delayMs));
    this.timer.unref?.();
  }

  private async tick(): Promise<void> {
    if (!this.running) {
      return;
    }
    const res = await this.pollOnce();
    if (!this.running) {
      return;
    }
    this.scheduleNext(this.nextDelayMs(res));
  }

  private nextDelayMs(result: RemotePollResult): number {
    if (result.status !== "error") {
      return this.intervalMs;
    }
    if (result.retryAfterMs !== undefined) {
      return Math.max(50, Math.min(result.retryAfterMs, this.maxBackoffMs));
    }
    const backoff = this.intervalMs * 2 ** Math.max(0, this.consecutiveFailures - 1);
    return Math.min(backoff, this.maxBackoffMs);
  }

  public async pollOnce(): Promise<RemotePollResult> {
    const url = `${this.baseUrl}/api/v1/firewall/config`;
    const headers: Record<string, string> = {
      Authorization: `Bearer ${this.token}`,
      Accept: "application/json",
      "User-Agent": "zasp-firewall-node/0.1.0",
    };
    if (this.etag) {
      headers["If-None-Match"] = this.etag;
    }

    const controller = new AbortController();
    this.activeAbort = controller;
    const abortTimer = setTimeout(() => controller.abort(), this.timeoutMs);
    abortTimer.unref?.();

    let resp: Response;
    try {
      resp = await runBypassingHooks(() =>
        fetch(url, {
          method: "GET",
          headers,
          signal: controller.signal,
        }),
      );
    } catch (err) {
      clearTimeout(abortTimer);
      if (this.activeAbort === controller) {
        this.activeAbort = undefined;
      }
      const msg = err instanceof Error ? err.message : String(err);
      return this.recordError(`remote policy request failed: ${msg}`);
    }

    const respEtag = resp.headers.get("etag") ?? undefined;

    if (resp.status === 304) {
      clearTimeout(abortTimer);
      if (this.activeAbort === controller) {
        this.activeAbort = undefined;
      }
      if (respEtag) {
        this.etag = respEtag;
      }
      this.consecutiveFailures = 0;
      return { status: "not_modified", httpStatus: 304, etag: this.etag };
    }

    if (resp.status !== 200) {
      clearTimeout(abortTimer);
      if (this.activeAbort === controller) {
        this.activeAbort = undefined;
      }
      const retryAfterMs = parseRetryAfterMs(
        resp.headers.get("retry-after"),
        this.maxBackoffMs,
      );
      return this.recordError(`remote policy HTTP ${resp.status}`, resp.status, retryAfterMs);
    }

    let body: string;
    try {
      body = await resp.text();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return this.recordError(`remote policy body read failed: ${msg}`, 200);
    } finally {
      clearTimeout(abortTimer);
      if (this.activeAbort === controller) {
        this.activeAbort = undefined;
      }
    }

    const applied = this.runtime.tryApplyRemoteConfigJson(body, respEtag);
    if (!applied) {
      return this.recordError(
        this.runtime.policyLastError ?? "invalid remote policy payload",
        200,
        undefined,
        false,
      );
    }

    this.etag = respEtag;
    this.consecutiveFailures = 0;
    return { status: "applied", httpStatus: 200, etag: respEtag };
  }

  private recordError(
    message: string,
    httpStatus?: number,
    retryAfterMs?: number,
    logWarning = true,
  ): RemotePollResult {
    this.consecutiveFailures += 1;
    if (logWarning) {
      logSafe(
        "warn",
        `zasp-firewall remote policy poll failed (${message}); keeping previous policy`,
        this.token,
      );
    }
    return {
      status: "error",
      httpStatus,
      etag: this.etag,
      retryAfterMs,
      error: message,
    };
  }
}
