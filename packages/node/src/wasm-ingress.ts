import type {
  AttackWaveDecision,
  CoreVerdict,
  RateLimitVerdict,
  WireAttackWaveHitRequest,
  WireIngressCheckRequest,
  WireRateLimitCheckRequest,
  WireTenantIdorCheckRequest,
  ZaspWasmExports,
} from "./wasm-types.js";

const ALLOW_VERDICT: CoreVerdict = Object.freeze({ action: "allow" });
const ALLOW_RATE_LIMIT: RateLimitVerdict = Object.freeze({ action: "allow" });
const INACTIVE_WAVE: AttackWaveDecision = Object.freeze({
  triggered: false,
  wave_active: false,
  action: "allow",
  detections: 0,
});

export type WithUtf8Fn = <T>(
  exp: ZaspWasmExports,
  value: string,
  fn: (ptr: number, len: number) => T,
) => T;

export type ReadLastResultFn = (exp: ZaspWasmExports) => string;

export function wasmCheckIngress(
  exp: ZaspWasmExports,
  handle: number,
  request: WireIngressCheckRequest,
  withUtf8: WithUtf8Fn,
  readResult: ReadLastResultFn,
): CoreVerdict {
  const serialized = JSON.stringify(request);
  const rc = withUtf8(exp, serialized, (ptr, len) =>
    exp.zasp_engine_check_ingress_json(handle, ptr, len),
  );
  if (rc === 0 || rc < 0) {
    return ALLOW_VERDICT;
  }
  return JSON.parse(readResult(exp)) as CoreVerdict;
}

export function wasmCheckRateLimit(
  exp: ZaspWasmExports,
  handle: number,
  request: WireRateLimitCheckRequest,
  withUtf8: WithUtf8Fn,
  readResult: ReadLastResultFn,
): RateLimitVerdict {
  const serialized = JSON.stringify(request);
  const rc = withUtf8(exp, serialized, (ptr, len) =>
    exp.zasp_engine_check_rate_limit_json(handle, ptr, len),
  );
  if (rc === 0 || rc < 0) {
    return ALLOW_RATE_LIMIT;
  }
  return JSON.parse(readResult(exp)) as RateLimitVerdict;
}

export function wasmRecordAttackWaveHit(
  exp: ZaspWasmExports,
  handle: number,
  request: WireAttackWaveHitRequest,
  withUtf8: WithUtf8Fn,
  readResult: ReadLastResultFn,
): AttackWaveDecision {
  const serialized = JSON.stringify(request);
  const rc = withUtf8(exp, serialized, (ptr, len) =>
    exp.zasp_engine_record_attack_wave_hit_json(handle, ptr, len),
  );
  if (rc < 0) {
    return INACTIVE_WAVE;
  }
  return JSON.parse(readResult(exp)) as AttackWaveDecision;
}

export function wasmCheckTenantIdor(
  exp: ZaspWasmExports,
  handle: number,
  request: WireTenantIdorCheckRequest,
  withUtf8: WithUtf8Fn,
  readResult: ReadLastResultFn,
): CoreVerdict {
  const serialized = JSON.stringify(request);
  const rc = withUtf8(exp, serialized, (ptr, len) =>
    exp.zasp_engine_check_tenant_idor_json(handle, ptr, len),
  );
  if (rc === 0 || rc < 0) {
    return ALLOW_VERDICT;
  }
  return JSON.parse(readResult(exp)) as CoreVerdict;
}
