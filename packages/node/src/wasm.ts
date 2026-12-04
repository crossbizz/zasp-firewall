import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type {
  CoreEventBatch,
  CoreVerdict,
  McpListToolsOutcome,
  StreamChunkResult,
  WireCheckRequest,
  WireIngressCheckRequest,
  WireMcpToolListRequest,
  WireMcpToolRequest,
  WireMlScoreRequest,
  WireScanTextRequest,
} from "./wasm-types.js";

export type {
  CoreEventBatch,
  CoreVerdict,
  McpListToolsOutcome,
  McpToolListDecision,
  StreamChunkResult,
  WireActorInfo,
  WireCheckRequest,
  WireIngressCheckRequest,
  WireInput,
  WireMcpToolListItem,
  WireMcpToolListRequest,
  WireMcpToolRequest,
  WireMlScoreRequest,
  WireRequestInfo,
  WireScanTextRequest,
} from "./wasm-types.js";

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
  zasp_engine_apply_policy_toml(
    handle: number,
    tomlPtr: number,
    tomlLen: number,
    fallbackPtr: number,
    fallbackLen: number,
  ): number;
  zasp_engine_config_json(handle: number): number;
  zasp_validate_policy_toml(tomlPtr: number, tomlLen: number): number;
  zasp_engine_check_json(handle: number, reqPtr: number, reqLen: number): number;
  zasp_engine_check_json_fast(handle: number, reqPtr: number, reqLen: number): number;
  zasp_engine_quick_allow_bin(handle: number, bufPtr: number, bufLen: number): number;
  zasp_engine_quick_ingress_pp(
    handle: number,
    dialectCode: number,
    bufPtr: number,
    bufLen: number,
  ): number;
  zasp_engine_scan_text_json(handle: number, reqPtr: number, reqLen: number): number;
  zasp_engine_authorize_mcp_json(handle: number, reqPtr: number, reqLen: number): number;
  zasp_engine_eval_mcp_list_json(handle: number, reqPtr: number, reqLen: number): number;
  zasp_engine_eval_ml_score_json(handle: number, reqPtr: number, reqLen: number): number;
  zasp_engine_has_ingress_rules(handle: number): number;
  zasp_engine_check_ingress_json(handle: number, reqPtr: number, reqLen: number): number;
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
const ALLOW_VERDICT: CoreVerdict = Object.freeze({ action: "allow" });
const SCRATCH_CAP = 64 * 1024;

let cachedExports: ZaspWasmExports | undefined;
let scratchPtr = 0;
let scratchInUse = false;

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
  // Fast path: encode directly into a preallocated WASM linear-memory scratch buffer
  // (docs/design.md §7) to avoid per-call WASM malloc/free and intermediate Uint8Arrays.
  if (!scratchInUse && value.length * 3 <= SCRATCH_CAP) {
    if (scratchPtr === 0) {
      scratchPtr = exp.zasp_alloc(SCRATCH_CAP);
    }
    scratchInUse = true;
    try {
      const view = new Uint8Array(exp.memory.buffer, scratchPtr, SCRATCH_CAP);
      const { written } = encoder.encodeInto(value, view);
      return fn(scratchPtr, written);
    } finally {
      scratchInUse = false;
    }
  }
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

export function validatePolicyToml(
  tomlStr: string,
): { ok: true; configJson: string } | { ok: false; error: string } {
  const exp = getExports();
  const rc = withUtf8Buffer(exp, tomlStr, (ptr, len) =>
    exp.zasp_validate_policy_toml(ptr, len),
  );
  const out = readLastResult(exp);
  if (rc === 0) {
    return { ok: true, configJson: out };
  }
  return { ok: false, error: out || "invalid policy TOML" };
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
      for (const sink of ["sql", "shell", "path", "ssrf", "nosql", "ingress"] as const) {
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

  public applyPolicyToml(tomlStr: string, fallbackMode?: string): number {
    this.ensureOpen();
    const rc = withUtf8Buffer(this.exp, tomlStr, (tomlPtr, tomlLen) => {
      if (fallbackMode && fallbackMode.trim().length > 0) {
        return withUtf8Buffer(this.exp, fallbackMode.trim(), (fbPtr, fbLen) =>
          this.exp.zasp_engine_apply_policy_toml(
            this.handle,
            tomlPtr,
            tomlLen,
            fbPtr,
            fbLen,
          ),
        );
      }
      return this.exp.zasp_engine_apply_policy_toml(
        this.handle,
        tomlPtr,
        tomlLen,
        0,
        0,
      );
    });
    const out = readLastResult(this.exp);
    if (rc !== 0) {
      throw new Error(out || "invalid policy TOML");
    }
    return Number.parseInt(out, 10);
  }

  public configJson(): string {
    this.ensureOpen();
    const rc = this.exp.zasp_engine_config_json(this.handle);
    if (rc !== 0) {
      return "{}";
    }
    return readLastResult(this.exp);
  }

  public check(request: WireCheckRequest): CoreVerdict {
    this.ensureOpen();
    const serialized = JSON.stringify(request);
    const rc = withUtf8Buffer(this.exp, serialized, (ptr, len) =>
      this.exp.zasp_engine_check_json_fast(this.handle, ptr, len),
    );
    if (rc === 0 || rc < 0) {
      return ALLOW_VERDICT;
    }
    const raw = readLastResult(this.exp);
    return JSON.parse(raw) as CoreVerdict;
  }

  /**
   * Zero-JSON binary fast check for classic sinks without argv/resolvedIps.
   * Returns `false` when `zasp-core` guarantees `Allow`, or `true` when full
   * JSON evaluation (policy overrides + event recording) is required.
   */
  public quickNeedsFullCheck(
    sinkKind: string,
    dialect: string | undefined,
    inputs: readonly { value: string }[],
    payload: string,
  ): boolean {
    this.ensureOpen();
    const kindCode =
      sinkKind === "sql"
        ? 1
        : sinkKind === "shell"
          ? 2
          : sinkKind === "path"
            ? 3
            : sinkKind === "ssrf"
              ? 4
              : sinkKind === "ingress"
                ? 5
                : 0;
    if (kindCode === 0 || inputs.length === 0 || payload.length === 0) {
      return kindCode === 0;
    }
    const dStr = dialect ?? "";
    let estBytes = 9 + dStr.length * 3 + payload.length * 3;
    for (let i = 0; i < inputs.length; i += 1) {
      estBytes += 4 + inputs[i]!.value.length * 3;
    }
    if (scratchInUse || estBytes > SCRATCH_CAP || inputs.length > 0xffff) {
      return true;
    }
    if (scratchPtr === 0) {
      scratchPtr = this.exp.zasp_alloc(SCRATCH_CAP);
    }
    scratchInUse = true;
    try {
      const mem = new Uint8Array(this.exp.memory.buffer, scratchPtr, SCRATCH_CAP);
      const dv = new DataView(this.exp.memory.buffer, scratchPtr, SCRATCH_CAP);
      mem[0] = kindCode;
      let off = 9;
      const dWritten = dStr.length > 0 ? encoder.encodeInto(dStr, mem.subarray(off)).written : 0;
      off += dWritten;
      const pWritten = encoder.encodeInto(payload, mem.subarray(off)).written;
      off += pWritten;
      dv.setUint16(1, dWritten, true);
      dv.setUint32(3, pWritten, true);
      dv.setUint16(7, inputs.length, true);
      for (let i = 0; i < inputs.length; i += 1) {
        const lenOff = off;
        off += 4;
        const val = inputs[i]!.value;
        const w = val.length > 0 ? encoder.encodeInto(val, mem.subarray(off)).written : 0;
        dv.setUint32(lenOff, w, true);
        off += w;
      }
      const rc = this.exp.zasp_engine_quick_allow_bin(this.handle, scratchPtr, off);
      return rc !== 0;
    } finally {
      scratchInUse = false;
    }
  }

  /**
   * Zero-allocation fast pre-check for ingress prototype pollution over a raw string or Buffer.
   * Returns `false` when `zasp-core` guarantees `Allow` without allocating inputs or JSON.
   */
  public quickIngressPpNeeded(
    dialect: "json" | "query" | "form",
    payload: string | Uint8Array,
  ): boolean {
    this.ensureOpen();
    if (payload.length === 0) {
      return false;
    }
    const dialectCode = dialect === "json" ? 1 : dialect === "query" ? 2 : 3;
    const isBytes = typeof payload !== "string";
    const maxLen = isBytes ? payload.byteLength : payload.length * 3;
    if (scratchInUse || maxLen > SCRATCH_CAP) {
      return true;
    }
    if (scratchPtr === 0) {
      scratchPtr = this.exp.zasp_alloc(SCRATCH_CAP);
    }
    scratchInUse = true;
    try {
      const mem = new Uint8Array(this.exp.memory.buffer, scratchPtr, SCRATCH_CAP);
      let written: number;
      if (isBytes) {
        mem.set(payload, 0);
        written = payload.byteLength;
      } else {
        written = encoder.encodeInto(payload, mem).written;
      }
      const rc = this.exp.zasp_engine_quick_ingress_pp(
        this.handle,
        dialectCode,
        scratchPtr,
        written,
      );
      return rc !== 0;
    } finally {
      scratchInUse = false;
    }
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

  public evaluateMlScore(request: WireMlScoreRequest): CoreVerdict {
    this.ensureOpen();
    const serialized = JSON.stringify(request);
    withUtf8Buffer(this.exp, serialized, (ptr, len) =>
      this.exp.zasp_engine_eval_ml_score_json(this.handle, ptr, len),
    );
    const raw = readLastResult(this.exp);
    return JSON.parse(raw) as CoreVerdict;
  }

  public hasIngressRules(): boolean {
    this.ensureOpen();
    return this.exp.zasp_engine_has_ingress_rules(this.handle) !== 0;
  }

  public checkIngress(request: WireIngressCheckRequest): CoreVerdict {
    this.ensureOpen();
    const serialized = JSON.stringify(request);
    const rc = withUtf8Buffer(this.exp, serialized, (ptr, len) =>
      this.exp.zasp_engine_check_ingress_json(this.handle, ptr, len),
    );
    if (rc === 0 || rc < 0) {
      return ALLOW_VERDICT;
    }
    const raw = readLastResult(this.exp);
    return JSON.parse(raw) as CoreVerdict;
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
