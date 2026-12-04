import zlib from "node:zlib";
import { logSafe } from "../config.js";
import { runBypassingHooks } from "../context.js";
import type { InventoryPayload } from "../discovery.js";
import type { HeartbeatPayload } from "../heartbeat.js";
import type { CoreEventBatch } from "../wasm.js";
import type { ExportResult, Exporter } from "./base.js";

const DEFAULT_TIMEOUT_MS = 5000;
const DEFAULT_MAX_BACKOFF_MS = 30_000;

export interface FirewallHttpExporterOptions {
  baseUrl: string;
  token: string;
  timeoutMs?: number;
  maxBackoffMs?: number;
  userAgent?: string;
}

export function parseRetryAfterMs(
  headerVal: string | null,
  maxBackoffMs: number,
): number | undefined {
  if (!headerVal) {
    return undefined;
  }
  const seconds = Number.parseFloat(headerVal.trim());
  if (!Number.isFinite(seconds)) {
    return undefined;
  }
  return Math.max(0, Math.min(seconds * 1000, maxBackoffMs));
}

export class FirewallHttpExporter implements Exporter {
  public readonly name = "firewall_http";
  private readonly baseUrl: string;
  private readonly token: string;
  private readonly timeoutMs: number;
  private readonly maxBackoffMs: number;
  private readonly userAgent: string;
  private activeController: AbortController | undefined;

  constructor(options: FirewallHttpExporterOptions) {
    this.baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.token = options.token;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.maxBackoffMs = options.maxBackoffMs ?? DEFAULT_MAX_BACKOFF_MS;
    this.userAgent = options.userAgent ?? "zasp-firewall-node/0.1.0";
  }

  public exportEvents(batch: CoreEventBatch): Promise<ExportResult> {
    return this.postGzipJson("/api/v1/firewall/events", batch);
  }

  public exportHeartbeat(payload: HeartbeatPayload): Promise<ExportResult> {
    return this.postGzipJson("/api/v1/firewall/heartbeat", payload);
  }

  public exportInventory(payload: InventoryPayload): Promise<ExportResult> {
    return this.postGzipJson("/api/v1/firewall/inventory", payload);
  }

  public close(): void {
    if (this.activeController) {
      this.activeController.abort();
      this.activeController = undefined;
    }
  }

  private async postGzipJson(
    endpointPath: string,
    payload: unknown,
  ): Promise<ExportResult> {
    const url = `${this.baseUrl}${endpointPath}`;
    const body = zlib.gzipSync(Buffer.from(JSON.stringify(payload), "utf8"));
    const controller = new AbortController();
    this.activeController = controller;
    const timeoutHandle = setTimeout(() => controller.abort(), this.timeoutMs);
    timeoutHandle.unref?.();

    try {
      const resp = await runBypassingHooks(() =>
        fetch(url, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${this.token}`,
            "Content-Type": "application/json",
            "Content-Encoding": "gzip",
            "User-Agent": this.userAgent,
            Connection: "close",
          },
          body,
          signal: controller.signal,
        }),
      );

      await resp.body?.cancel().catch(() => {});

      if (resp.status >= 200 && resp.status < 300) {
        return { status: "ok", httpStatus: resp.status };
      }

      const retryAfterMs = parseRetryAfterMs(
        resp.headers.get("retry-after"),
        this.maxBackoffMs,
      );
      logSafe("warn", `zasp-firewall reporter HTTP ${resp.status}`, this.token);
      if (resp.status === 429 || (resp.status >= 500 && resp.status < 600)) {
        return {
          status: "retry",
          retryAfterMs,
          httpStatus: resp.status,
          error: `HTTP ${resp.status}`,
        };
      }
      return {
        status: "drop",
        httpStatus: resp.status,
        error: `HTTP ${resp.status}`,
      };
    } catch (err) {
      const name = err instanceof Error ? err.name : typeof err;
      logSafe(
        "warn",
        `zasp-firewall reporter transport error: ${name}`,
        this.token,
      );
      return { status: "retry", error: name };
    } finally {
      clearTimeout(timeoutHandle);
      if (this.activeController === controller) {
        this.activeController = undefined;
      }
    }
  }
}
