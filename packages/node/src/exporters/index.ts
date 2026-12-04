import type { AgentConfig } from "../config.js";
import {
  type ExportResult,
  type ExportStatus,
  type Exporter,
  type ExporterFactory,
  ExporterRegistry as BaseExporterRegistry,
} from "./base.js";
import { CompositeExporter } from "./composite.js";
import {
  FirewallHttpExporter,
  type FirewallHttpExporterOptions,
} from "./http-exporter.js";
import {
  JsonlFileExporter,
  type JsonlFileExporterOptions,
} from "./jsonl-exporter.js";

export class ExporterRegistry extends BaseExporterRegistry {
  constructor() {
    super({
      firewall_http: (opts) =>
        new FirewallHttpExporter(opts as unknown as FirewallHttpExporterOptions),
      jsonl_file: (opts) =>
        new JsonlFileExporter(opts as unknown as JsonlFileExporterOptions),
    });
  }
}

export function buildDefaultExporter(
  config: AgentConfig,
  reportingFilePath?: string,
  timeoutMs = 5000,
): Exporter | undefined {
  if (config.disabled) {
    return undefined;
  }
  const adapters: Exporter[] = [];
  if (config.zaspUrl && config.zaspToken) {
    adapters.push(
      new FirewallHttpExporter({
        baseUrl: config.zaspUrl,
        token: config.zaspToken,
        timeoutMs,
      }),
    );
  }
  const filePath = reportingFilePath ?? config.logFile;
  if (filePath) {
    adapters.push(
      new JsonlFileExporter({
        filePath,
        metadataOnly: true,
        tokenToRedact: config.zaspToken,
      }),
    );
  }
  if (adapters.length === 0) {
    return undefined;
  }
  if (adapters.length === 1) {
    return adapters[0];
  }
  return new CompositeExporter(adapters);
}

export {
  CompositeExporter,
  FirewallHttpExporter,
  JsonlFileExporter,
  type ExportResult,
  type ExportStatus,
  type Exporter,
  type ExporterFactory,
  type FirewallHttpExporterOptions,
  type JsonlFileExporterOptions,
};
