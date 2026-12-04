import fs from "node:fs";
import path from "node:path";
import { logSafe } from "../config.js";
import { runBypassingHooks } from "../context.js";
import type { InventoryPayload } from "../discovery.js";
import type { HeartbeatPayload } from "../heartbeat.js";
import type { CoreEventBatch } from "../wasm.js";
import type { ExportResult, Exporter } from "./base.js";

export interface JsonlFileExporterOptions {
  filePath: string;
  metadataOnly?: boolean;
  tokenToRedact?: string;
}

function stripMetadataOnlyEvidence(batch: CoreEventBatch): Record<string, unknown> {
  const safeEvents = Array.isArray(batch.events)
    ? batch.events.map((item) => {
        if (item && typeof item === "object" && "evidence" in item) {
          const copy = { ...(item as Record<string, unknown>) };
          delete copy.evidence;
          return copy;
        }
        return item;
      })
    : [];
  return {
    ...batch,
    events: safeEvents,
  };
}

export class JsonlFileExporter implements Exporter {
  public readonly name = "jsonl_file";
  public readonly filePath: string;
  private readonly metadataOnly: boolean;
  private readonly tokenToRedact: string | undefined;

  constructor(options: JsonlFileExporterOptions) {
    this.filePath = options.filePath;
    this.metadataOnly = options.metadataOnly ?? true;
    this.tokenToRedact = options.tokenToRedact;
  }

  public async exportEvents(batch: CoreEventBatch): Promise<ExportResult> {
    const payload = this.metadataOnly
      ? stripMetadataOnlyEvidence(batch)
      : { ...batch };
    return this.writeRecord("events", payload);
  }

  public async exportHeartbeat(payload: HeartbeatPayload): Promise<ExportResult> {
    return this.writeRecord("heartbeat", { ...payload });
  }

  public async exportInventory(payload: InventoryPayload): Promise<ExportResult> {
    return this.writeRecord("inventory", { ...payload });
  }

  public close(): void {
    // No persistent file descriptor held across flushes.
  }

  private writeRecord(kind: string, payload: Record<string, unknown>): ExportResult {
    let line = JSON.stringify({ kind, ...payload });
    if (this.tokenToRedact && line.includes(this.tokenToRedact)) {
      line = line.split(this.tokenToRedact).join("[REDACTED_TOKEN]");
    }
    try {
      runBypassingHooks(() => {
        const dir = path.dirname(this.filePath);
        if (dir && dir !== ".") {
          fs.mkdirSync(dir, { recursive: true });
        }
        fs.appendFileSync(this.filePath, `${line}\n`, "utf8");
      });
      return { status: "ok" };
    } catch (err) {
      const name = err instanceof Error ? err.name : typeof err;
      logSafe(
        "warn",
        `zasp-firewall jsonl exporter write error: ${name}`,
        this.tokenToRedact,
      );
      return { status: "retry", error: name };
    }
  }
}
