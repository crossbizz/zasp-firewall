import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export interface WireInput {
  source: string;
  path: string;
  value: string;
}

export interface WireRequestInfo {
  id?: string;
  method?: string;
  route?: string;
  client_ip?: string;
  user_agent?: string;
}

export interface WireActorInfo {
  user_id?: string;
  role?: string;
  tenant_id?: string;
}

export interface WireCheckRequest {
  inputs?: WireInput[];
  raw_inputs?: string[];
  sink_kind: string;
  sink_package?: string;
  sink_operation?: string;
  dialect?: string;
  payload: string;
  argv?: string[];
  resolved_ip?: string;
  resolved_ips?: string[];
  service?: string;
  request?: WireRequestInfo;
  actor?: WireActorInfo;
  event_id?: string;
  timestamp?: string;
}

export interface WireScanTextRequest {
  direction?: "input" | "output" | "tool_result";
  text: string;
  sink_package?: string;
  sink_operation?: string;
  provider?: string;
  model?: string;
  agent_id?: string;
  service?: string;
  request?: WireRequestInfo;
  actor?: WireActorInfo;
  event_id?: string;
  timestamp?: string;
}

export interface WireMcpToolRequest {
  server_identity: string;
  tool_name: string;
  role?: string;
  tool_risk?: string;
  read_only_hint?: boolean;
  destructive_hint?: boolean;
  open_world_hint?: boolean;
  tool_description?: string;
  schema_descriptions?: string[];
  arguments_text?: string;
  sink_package?: string;
  sink_operation?: string;
  service?: string;
  request?: WireRequestInfo;
  actor?: WireActorInfo;
  event_id?: string;
  timestamp?: string;
}

export interface WireMcpToolListItem {
  name: string;
  description?: string;
  schema_descriptions?: string[];
  tool_risk?: string;
  read_only_hint?: boolean;
  destructive_hint?: boolean;
  open_world_hint?: boolean;
}

export interface WireMcpToolListRequest {
  server_identity: string;
  tools: WireMcpToolListItem[];
  role?: string;
  sink_package?: string;
  sink_operation?: string;
  service?: string;
  request?: WireRequestInfo;
  actor?: WireActorInfo;
  timestamp?: string;
}

export interface McpToolListDecision {
  name: string;
  allowed: boolean;
  verdict: CoreVerdict;
  risk: string;
}

export interface McpListToolsOutcome {
  allowed_names: string[];
  removed_names: string[];
  decisions: McpToolListDecision[];
}

export interface CoreVerdict {
  action: "allow" | "monitor" | "redact" | "block";
  rule_id?: string;
  redacted_text?: string;
  input_source?: { source: string; path: string };
}

export interface StreamChunkResult {
  output: string;
  action: "allow" | "monitor" | "redact" | "block";
  rule_id?: string;
  redacted: boolean;
}

export interface CoreEventBatch {
  schema: string;
  instance_id: string;
  events: Array<Record<string, unknown>>;
}

interface ZaspWasmExports extends WebAssembly.Exports {
  memory: WebAssembly.Memory;
  zasp_alloc(len: number): number;
  zasp_dealloc(ptr: number, len: number): void;
  zasp_result_ptr(): number;
  zasp_result_len(): number;
  zasp_core_version(): number;
  zasp_engine_new(cfgPtr: number, cfgLen: number): number;
  zasp_engine_free(handle: number): number;
  zasp_engine_swap_config(handle: number, cfgPtr: number, cfgLen: number): number;
  zasp_engine_check_json(handle: number, reqPtr: number, reqLen: number): number;
  zasp_engine_scan_text_json(handle: number, reqPtr: number, reqLen: number): number;
  zasp_engine_authorize_mcp_json(handle: number, reqPtr: number, reqLen: number): number;
  zasp_engine_eval_mcp_list_json(handle: number, reqPtr: number, reqLen: number): number;
  zasp_stream_new(engineHandle: number, dirPtr: number, dirLen: number): number;
  zasp_stream_push(streamHandle: number, chunkPtr: number, chunkLen: number): number;
  zasp_stream_finish(streamHandle: number): number;
  zasp_stream_free(streamHandle: number): number;
  zasp_engine_drain_batch_json(
    handle: number,
    instPtr: number,
    instLen: number,
    maxEvents: number,
  ): number;
  zasp_engine_buffered_events(handle: number): number;
  zasp_engine_dropped_events(handle: number): number;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();

let cachedExports: ZaspWasmExports | undefined;

function resolveWasmPath(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.join(here, "zasp_core_wasm.wasm"),
    path.resolve(here, "..", "dist", "zasp_core_wasm.wasm"),
    path.resolve(
      here,
      "..",
      "..",
      "..",
      "target",
      "wasm32-unknown-unknown",
      "release",
      "zasp_core_wasm.wasm",
    ),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  throw new Error(
    `zasp_core_wasm.wasm not found; searched: ${candidates.join(", ")}`,
  );
}

function getExports(): ZaspWasmExports {
  if (cachedExports) {
    return cachedExports;
  }
  const bytes = fs.readFileSync(resolveWasmPath());
  const mod = new WebAssembly.Module(bytes);
  const instance = new WebAssembly.Instance(mod, {});
  cachedExports = instance.exports as ZaspWasmExports;
  return cachedExports;
}

function readLastResult(exp: ZaspWasmExports): string {
  const ptr = exp.zasp_result_ptr();
  const len = exp.zasp_result_len();
  if (len === 0) {
    return "";
  }
  const view = new Uint8Array(exp.memory.buffer, ptr, len);
  return decoder.decode(view);
}

function withUtf8Buffer<T>(
  exp: ZaspWasmExports,
  value: string,
  fn: (ptr: number, len: number) => T,
): T {
  const bytes = encoder.encode(value);
  const ptr = exp.zasp_alloc(bytes.length);
  try {
    const view = new Uint8Array(exp.memory.buffer, ptr, bytes.length);
    view.set(bytes);
    return fn(ptr, bytes.length);
  } finally {
    exp.zasp_dealloc(ptr, bytes.length);
  }
}

export function coreVersion(): string {
  const exp = getExports();
  exp.zasp_core_version();
  return readLastResult(exp);
}

export class WasmCoreEngine {
  private readonly exp: ZaspWasmExports;
  private handle: number;

  constructor(configJson?: string) {
    this.exp = getExports();
    if (configJson && configJson.trim().length > 0) {
      this.handle = withUtf8Buffer(this.exp, configJson, (ptr, len) =>
        this.exp.zasp_engine_new(ptr, len),
      );
    } else {
      this.handle = this.exp.zasp_engine_new(0, 0);
    }
    if (this.handle === 0) {
      const err = readLastResult(this.exp) || "failed to initialize zasp-core engine";
      throw new Error(err);
    }
    // Warm up WASM JSON deserialization and all classic detector paths during init so
    // V8 lazy Liftoff/TurboFan compilation never counts against the first request's deadline.
    try {
      const dummyInputs = [{ source: "query", path: "q", value: "warmup" }];
      const warmupId = crypto.randomUUID();
      const warmupTs = new Date().toISOString();
      for (const sink of ["sql", "shell", "path", "ssrf"] as const) {
        this.check({
          inputs: dummyInputs,
          sink_kind: sink,
          sink_package: "warmup",
          sink_operation: "init",
          payload: "benign",
          event_id: warmupId,
          timestamp: warmupTs,
        });
      }
    } catch {
      // Ignore warm-up errors.
    }
  }

  public swapConfigJson(configJson: string): number {
    this.ensureOpen();
    const rc = withUtf8Buffer(this.exp, configJson, (ptr, len) =>
      this.exp.zasp_engine_swap_config(this.handle, ptr, len),
    );
    const out = readLastResult(this.exp);
    if (rc !== 0) {
      throw new Error(out || "invalid config JSON");
    }
    return Number.parseInt(out, 10);
  }

  public check(request: WireCheckRequest): CoreVerdict {
    this.ensureOpen();
    const serialized = JSON.stringify(request);
    withUtf8Buffer(this.exp, serialized, (ptr, len) =>
      this.exp.zasp_engine_check_json(this.handle, ptr, len),
    );
    const raw = readLastResult(this.exp);
    return JSON.parse(raw) as CoreVerdict;
  }

  public scanText(request: WireScanTextRequest): CoreVerdict {
    this.ensureOpen();
    const serialized = JSON.stringify(request);
    withUtf8Buffer(this.exp, serialized, (ptr, len) =>
      this.exp.zasp_engine_scan_text_json(this.handle, ptr, len),
    );
    const raw = readLastResult(this.exp);
    return JSON.parse(raw) as CoreVerdict;
  }

  public authorizeMcpTool(request: WireMcpToolRequest): CoreVerdict {
    this.ensureOpen();
    const serialized = JSON.stringify(request);
    withUtf8Buffer(this.exp, serialized, (ptr, len) =>
      this.exp.zasp_engine_authorize_mcp_json(this.handle, ptr, len),
    );
    const raw = readLastResult(this.exp);
    return JSON.parse(raw) as CoreVerdict;
  }

  public evaluateMcpToolList(request: WireMcpToolListRequest): McpListToolsOutcome {
    this.ensureOpen();
    const serialized = JSON.stringify(request);
    withUtf8Buffer(this.exp, serialized, (ptr, len) =>
      this.exp.zasp_engine_eval_mcp_list_json(this.handle, ptr, len),
    );
    const raw = readLastResult(this.exp);
    return JSON.parse(raw) as McpListToolsOutcome;
  }

  public createStreamScanner(
    direction: "input" | "output" | "tool_result" = "output",
  ): WasmStreamScanner {
    this.ensureOpen();
    const streamHandle = withUtf8Buffer(this.exp, direction, (ptr, len) =>
      this.exp.zasp_stream_new(this.handle, ptr, len),
    );
    if (streamHandle === 0) {
      throw new Error("failed to create WASM stream scanner");
    }
    return new WasmStreamScanner(this.exp, streamHandle);
  }

  public drainEventBatch(instanceId: string, maxEvents = 100): CoreEventBatch {
    this.ensureOpen();
    withUtf8Buffer(this.exp, instanceId, (ptr, len) =>
      this.exp.zasp_engine_drain_batch_json(this.handle, ptr, len, maxEvents),
    );
    const raw = readLastResult(this.exp);
    return JSON.parse(raw) as CoreEventBatch;
  }

  public bufferedEvents(): number {
    this.ensureOpen();
    return this.exp.zasp_engine_buffered_events(this.handle);
  }

  public droppedEvents(): number {
    this.ensureOpen();
    return this.exp.zasp_engine_dropped_events(this.handle);
  }

  public free(): void {
    if (this.handle !== 0) {
      this.exp.zasp_engine_free(this.handle);
      this.handle = 0;
    }
  }

  private ensureOpen(): void {
    if (this.handle === 0) {
      throw new Error("WasmCoreEngine has already been freed");
    }
  }
}

export class WasmStreamScanner {
  private readonly exp: ZaspWasmExports;
  private handle: number;

  public constructor(exp: ZaspWasmExports, handle: number) {
    this.exp = exp;
    this.handle = handle;
  }

  public pushChunk(chunk: string): StreamChunkResult {
    this.ensureOpen();
    withUtf8Buffer(this.exp, chunk, (ptr, len) =>
      this.exp.zasp_stream_push(this.handle, ptr, len),
    );
    const raw = readLastResult(this.exp);
    return JSON.parse(raw) as StreamChunkResult;
  }

  public finish(): StreamChunkResult {
    this.ensureOpen();
    this.exp.zasp_stream_finish(this.handle);
    const raw = readLastResult(this.exp);
    return JSON.parse(raw) as StreamChunkResult;
  }

  public free(): void {
    if (this.handle !== 0) {
      this.exp.zasp_stream_free(this.handle);
      this.handle = 0;
    }
  }

  private ensureOpen(): void {
    if (this.handle === 0) {
      throw new Error("WasmStreamScanner has already been freed");
    }
  }
}
