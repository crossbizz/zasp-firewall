import type { InventoryPayload } from "../discovery.js";
import type { HeartbeatPayload } from "../heartbeat.js";
import type { CoreEventBatch } from "../wasm.js";
import type { ExportResult, Exporter } from "./base.js";

const MAX_DEDUP_KEYS = 128;

function batchKey(batch: CoreEventBatch): string | undefined {
  if (!Array.isArray(batch.events) || batch.events.length === 0) {
    return undefined;
  }
  const ids = batch.events
    .map((e) =>
      e && typeof e === "object" && "event_id" in e
        ? String((e as { event_id?: unknown }).event_id ?? "")
        : "",
    )
    .filter((id) => id.length > 0);
  return ids.length > 0 ? ids.join("|") : undefined;
}

export class CompositeExporter implements Exporter {
  public readonly name = "composite";
  private readonly children: Exporter[];
  private readonly deliveredOrder: string[] = [];
  private readonly deliveredSet = new Set<string>();

  constructor(exporters: Exporter[]) {
    this.children = [...exporters];
  }

  public get exporters(): Exporter[] {
    return [...this.children];
  }

  private markDelivered(idx: number, key: string): void {
    const token = `${idx}:${key}`;
    if (this.deliveredSet.has(token)) {
      return;
    }
    if (this.deliveredOrder.length >= MAX_DEDUP_KEYS) {
      const evicted = this.deliveredOrder.shift();
      if (evicted !== undefined) {
        this.deliveredSet.delete(evicted);
      }
    }
    this.deliveredOrder.push(token);
    this.deliveredSet.add(token);
  }

  public async exportEvents(batch: CoreEventBatch): Promise<ExportResult> {
    const key = batchKey(batch);
    let anyRetry = false;
    let anyOk = false;
    let retryAfterMs: number | undefined;

    for (let idx = 0; idx < this.children.length; idx += 1) {
      const child = this.children[idx];
      if (!child) continue;
      const dedupToken = key !== undefined ? `${idx}:${key}` : undefined;
      if (dedupToken && this.deliveredSet.has(dedupToken)) {
        anyOk = true;
        continue;
      }
      const res = await child.exportEvents(batch);
      if (res.status === "ok") {
        anyOk = true;
        if (key !== undefined) {
          this.markDelivered(idx, key);
        }
      } else if (res.status === "retry") {
        anyRetry = true;
        if (res.retryAfterMs !== undefined) {
          retryAfterMs =
            retryAfterMs === undefined
              ? res.retryAfterMs
              : Math.max(retryAfterMs, res.retryAfterMs);
        }
      }
    }
    if (anyRetry) {
      return { status: "retry", retryAfterMs };
    }
    return { status: anyOk || this.children.length === 0 ? "ok" : "drop" };
  }

  public exportHeartbeat(payload: HeartbeatPayload): Promise<ExportResult> {
    return this.fanout((c) => c.exportHeartbeat(payload));
  }

  public exportInventory(payload: InventoryPayload): Promise<ExportResult> {
    return this.fanout((c) => c.exportInventory(payload));
  }

  public close(): void {
    for (const child of this.children) {
      try {
        child.close();
      } catch {
        // Ignore adapter cleanup errors.
      }
    }
  }

  private async fanout(
    fn: (child: Exporter) => Promise<ExportResult>,
  ): Promise<ExportResult> {
    let anyRetry = false;
    let anyOk = false;
    let retryAfterMs: number | undefined;

    for (const child of this.children) {
      const res = await fn(child);
      if (res.status === "ok") {
        anyOk = true;
      } else if (res.status === "retry") {
        anyRetry = true;
        if (res.retryAfterMs !== undefined) {
          retryAfterMs =
            retryAfterMs === undefined
              ? res.retryAfterMs
              : Math.max(retryAfterMs, res.retryAfterMs);
        }
      }
    }
    if (anyRetry) {
      return { status: "retry", retryAfterMs };
    }
    return { status: anyOk || this.children.length === 0 ? "ok" : "drop" };
  }
}
