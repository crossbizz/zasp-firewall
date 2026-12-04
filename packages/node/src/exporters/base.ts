import type { InventoryPayload } from "../discovery.js";
import type { HeartbeatPayload } from "../heartbeat.js";
import type { CoreEventBatch } from "../wasm.js";

export type ExportStatus = "ok" | "retry" | "drop";

export interface ExportResult {
  status: ExportStatus;
  retryAfterMs?: number;
  httpStatus?: number;
  error?: string;
}

/**
 * Interface implemented by all telemetry transport adapters.
 *
 * Built-in adapters:
 * - `firewall_http`: Zasp firewall endpoints (`/api/v1/firewall/{events,heartbeat,inventory}`)
 * - `jsonl_file`: Local newline-delimited JSON file (offline/standalone)
 * - Future third adapter (`zasp_sensor_ingest`): blocked pending owner specification
 *   of Zasp's existing private sensor ingest path (see `progress.md` Blocked).
 */
export interface Exporter {
  readonly name: string;
  exportEvents(batch: CoreEventBatch): Promise<ExportResult>;
  exportHeartbeat(payload: HeartbeatPayload): Promise<ExportResult>;
  exportInventory(payload: InventoryPayload): Promise<ExportResult>;
  close(): void;
}

export type ExporterFactory = (options?: Record<string, unknown>) => Exporter;

export class ExporterRegistry {
  private readonly factories = new Map<string, ExporterFactory>();

  constructor(initial?: Record<string, ExporterFactory>) {
    if (initial) {
      for (const [k, v] of Object.entries(initial)) {
        this.register(k, v);
      }
    }
  }

  public register(name: string, factory: ExporterFactory): void {
    const key = name.trim().toLowerCase();
    if (!key) {
      throw new Error("exporter adapter name must not be empty");
    }
    this.factories.set(key, factory);
  }

  public names(): string[] {
    return Array.from(this.factories.keys()).sort();
  }

  public create(name: string, options?: Record<string, unknown>): Exporter {
    const key = name.trim().toLowerCase();
    const factory = this.factories.get(key);
    if (!factory) {
      throw new Error(`unknown exporter adapter: '${name}'`);
    }
    return factory(options);
  }
}
