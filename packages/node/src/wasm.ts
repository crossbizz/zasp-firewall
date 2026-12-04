import crypto from "node:crypto";
import {
  wasmCheckIngress,
  wasmCheckRateLimit,
  wasmCheckTenantIdor,
  wasmRecordAttackWaveHit,
} from "./wasm-ingress.js";
import {
  getWasmExports,
  getWasmScratchCap,
  isWasmScratchInUse,
  readLastWasmResult,
  withUtf8Buffer,
  withWasmScratch,
} from "./wasm-loader.js";
import { WasmStreamScanner } from "./wasm-stream.js";
import type {
  AttackWaveDecision,
  CoreEventBatch,
  CoreVerdict,
  McpListToolsOutcome,
  RateLimitVerdict,
  WireAttackWaveHitRequest,
  WireCheckRequest,
  WireIngressCheckRequest,
  WireMcpToolListRequest,
  WireMcpToolRequest,
  WireMlScoreRequest,
  WireRateLimitCheckRequest,
  WireScanTextRequest,
  WireTenantIdorCheckRequest,
  ZaspWasmExports,
} from "./wasm-types.js";

export { WasmStreamScanner } from "./wasm-stream.js";

export type {
  AttackWaveDecision,
  CoreEventBatch,
  CoreVerdict,
  McpListToolsOutcome,
  McpToolListDecision,
  RateLimitVerdict,
  StreamChunkResult,
  WireActorInfo,
  WireAttackWaveHitRequest,
  WireCheckRequest,
  WireIngressCheckRequest,
  WireInput,
  WireMcpToolListItem,
  WireMcpToolListRequest,
  WireMcpToolRequest,
  WireMlScoreRequest,
  WireRateLimitCheckRequest,
  WireRequestInfo,
  WireScanTextRequest,
  WireTenantIdorCheckRequest,
} from "./wasm-types.js";

const ALLOW_VERDICT: CoreVerdict = Object.freeze({ action: "allow" });

export function coreVersion(): string {
  const exp = getWasmExports();
  exp.zasp_core_version();
  return readLastWasmResult(exp);
}

export function validatePolicyToml(
  tomlStr: string,
): { ok: true; configJson: string } | { ok: false; error: string } {
  const exp = getWasmExports();
  const rc = withUtf8Buffer(exp, tomlStr, (ptr, len) =>
    exp.zasp_validate_policy_toml(ptr, len),
  );
  const out = readLastWasmResult(exp);
  return rc === 0 ? { ok: true, configJson: out } : { ok: false, error: out || "invalid policy TOML" };
}

export function validateRemoteConfigJson(
  rawJson: string,
): { ok: true; configJson: string } | { ok: false; error: string } {
  const exp = getWasmExports();
  const rc = withUtf8Buffer(exp, rawJson, (ptr, len) =>
    exp.zasp_validate_remote_config_json(ptr, len),
  );
  const out = readLastWasmResult(exp);
  return rc === 0
    ? { ok: true, configJson: out }
    : { ok: false, error: out || "invalid remote config JSON" };
}

export class WasmCoreEngine {
  private readonly exp: ZaspWasmExports;
  private handle: number;

  constructor(configJson?: string) {
    this.exp = getWasmExports();
    if (configJson && configJson.trim().length > 0) {
      this.handle = withUtf8Buffer(this.exp, configJson, (ptr, len) =>
        this.exp.zasp_engine_new(ptr, len),
      );
    } else {
      this.handle = this.exp.zasp_engine_new(0, 0);
    }
    if (this.handle === 0) {
      const err = readLastWasmResult(this.exp) || "failed to initialize zasp-core engine";
      throw new Error(err);
    }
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
    const out = readLastWasmResult(this.exp);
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
    const out = readLastWasmResult(this.exp);
    if (rc !== 0) {
      throw new Error(out || "invalid policy TOML");
    }
    return Number.parseInt(out, 10);
  }

  public applyRemoteConfigJson(rawJson: string): number {
    this.ensureOpen();
    const rc = withUtf8Buffer(this.exp, rawJson, (ptr, len) =>
      this.exp.zasp_engine_apply_remote_config_json(this.handle, ptr, len),
    );
    const out = readLastWasmResult(this.exp);
    if (rc !== 0) {
      throw new Error(out || "invalid remote config JSON");
    }
    return Number.parseInt(out, 10);
  }

  public configJson(): string {
    this.ensureOpen();
    const rc = this.exp.zasp_engine_config_json(this.handle);
    if (rc !== 0) {
      return "{}";
    }
    return readLastWasmResult(this.exp);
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
    return JSON.parse(readLastWasmResult(this.exp)) as CoreVerdict;
  }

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
    if (isWasmScratchInUse() || estBytes > getWasmScratchCap() || inputs.length > 0xffff) {
      return true;
    }
    return withWasmScratch(this.exp, (ptr, mem, dv, enc) => {
      mem[0] = kindCode;
      let off = 9;
      const dWritten = dStr.length > 0 ? enc.encodeInto(dStr, mem.subarray(off)).written : 0;
      off += dWritten;
      const pWritten = enc.encodeInto(payload, mem.subarray(off)).written;
      off += pWritten;
      dv.setUint16(1, dWritten, true);
      dv.setUint32(3, pWritten, true);
      dv.setUint16(7, inputs.length, true);
      for (let i = 0; i < inputs.length; i += 1) {
        const lenOff = off;
        off += 4;
        const val = inputs[i]!.value;
        const w = val.length > 0 ? enc.encodeInto(val, mem.subarray(off)).written : 0;
        dv.setUint32(lenOff, w, true);
        off += w;
      }
      return this.exp.zasp_engine_quick_allow_bin(this.handle, ptr, off) !== 0;
    });
  }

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
    if (isWasmScratchInUse() || maxLen > getWasmScratchCap()) {
      return true;
    }
    return withWasmScratch(this.exp, (ptr, mem, _dv, enc) => {
      let written: number;
      if (isBytes) {
        mem.set(payload, 0);
        written = payload.byteLength;
      } else {
        written = enc.encodeInto(payload, mem).written;
      }
      return this.exp.zasp_engine_quick_ingress_pp(this.handle, dialectCode, ptr, written) !== 0;
    });
  }

  public scanText(request: WireScanTextRequest): CoreVerdict {
    this.ensureOpen();
    withUtf8Buffer(this.exp, JSON.stringify(request), (ptr, len) =>
      this.exp.zasp_engine_scan_text_json(this.handle, ptr, len),
    );
    return JSON.parse(readLastWasmResult(this.exp)) as CoreVerdict;
  }

  public authorizeMcpTool(request: WireMcpToolRequest): CoreVerdict {
    this.ensureOpen();
    withUtf8Buffer(this.exp, JSON.stringify(request), (ptr, len) =>
      this.exp.zasp_engine_authorize_mcp_json(this.handle, ptr, len),
    );
    return JSON.parse(readLastWasmResult(this.exp)) as CoreVerdict;
  }

  public evaluateMcpToolList(request: WireMcpToolListRequest): McpListToolsOutcome {
    this.ensureOpen();
    withUtf8Buffer(this.exp, JSON.stringify(request), (ptr, len) =>
      this.exp.zasp_engine_eval_mcp_list_json(this.handle, ptr, len),
    );
    return JSON.parse(readLastWasmResult(this.exp)) as McpListToolsOutcome;
  }

  public evaluateMlScore(request: WireMlScoreRequest): CoreVerdict {
    this.ensureOpen();
    withUtf8Buffer(this.exp, JSON.stringify(request), (ptr, len) =>
      this.exp.zasp_engine_eval_ml_score_json(this.handle, ptr, len),
    );
    return JSON.parse(readLastWasmResult(this.exp)) as CoreVerdict;
  }

  public hasIngressRules(): boolean {
    this.ensureOpen();
    return this.exp.zasp_engine_has_ingress_rules(this.handle) !== 0;
  }

  public checkIngress(request: WireIngressCheckRequest): CoreVerdict {
    this.ensureOpen();
    return wasmCheckIngress(this.exp, this.handle, request, withUtf8Buffer, readLastWasmResult);
  }

  public hasRateLimits(): boolean {
    this.ensureOpen();
    return this.exp.zasp_engine_has_rate_limits(this.handle) !== 0;
  }

  public checkRateLimit(request: WireRateLimitCheckRequest): RateLimitVerdict {
    this.ensureOpen();
    return wasmCheckRateLimit(this.exp, this.handle, request, withUtf8Buffer, readLastWasmResult);
  }

  public recordAttackWaveHit(request: WireAttackWaveHitRequest): AttackWaveDecision {
    this.ensureOpen();
    return wasmRecordAttackWaveHit(
      this.exp,
      this.handle,
      request,
      withUtf8Buffer,
      readLastWasmResult,
    );
  }

  public hasTenantIdorRules(): boolean {
    this.ensureOpen();
    return this.exp.zasp_engine_has_tenant_idor_rules(this.handle) !== 0;
  }

  public unparseableSqlCount(): number {
    this.ensureOpen();
    return this.exp.zasp_engine_unparseable_sql_count(this.handle);
  }

  public checkTenantIdor(request: WireTenantIdorCheckRequest): CoreVerdict {
    this.ensureOpen();
    return wasmCheckTenantIdor(this.exp, this.handle, request, withUtf8Buffer, readLastWasmResult);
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
    return new WasmStreamScanner(this.exp, streamHandle, withUtf8Buffer, readLastWasmResult);
  }

  public drainEventBatch(instanceId: string, maxEvents = 100): CoreEventBatch {
    this.ensureOpen();
    withUtf8Buffer(this.exp, instanceId, (ptr, len) =>
      this.exp.zasp_engine_drain_batch_json(this.handle, ptr, len, maxEvents),
    );
    return JSON.parse(readLastWasmResult(this.exp)) as CoreEventBatch;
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
