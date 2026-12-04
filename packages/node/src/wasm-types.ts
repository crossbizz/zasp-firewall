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
  agent_id?: string;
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

export interface WireMlScoreRequest {
  score: number;
  threshold_override?: number;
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

export interface WireIngressCheckRequest {
  client_ip?: string;
  forwarded_for?: string;
  user_agent?: string;
  user_id?: string;
  route?: string;
  method?: string;
  service?: string;
  sink_package?: string;
  request?: WireRequestInfo;
  actor?: WireActorInfo;
  event_id?: string;
  timestamp?: string;
  now_ms?: number;
}

export interface WireAttackWaveHitRequest {
  client_ip?: string;
  forwarded_for?: string;
  user_id?: string;
  rule_id: string;
  route?: string;
  method?: string;
  now_ms: number;
  service?: string;
  sink_package?: string;
  request?: WireRequestInfo;
  actor?: WireActorInfo;
  event_id?: string;
  timestamp?: string;
}

export interface AttackWaveDecision {
  triggered: boolean;
  wave_active: boolean;
  action: "allow" | "monitor" | "block";
  rule_id?: string;
  detections: number;
}

export interface WireTenantIdorCheckRequest {
  sql: string;
  dialect?: string;
  tenant_id?: string;
  params?: string[];
  named_params?: Record<string, string>;
  sink_package?: string;
  sink_operation?: string;
  service?: string;
  request?: WireRequestInfo;
  actor?: WireActorInfo;
  event_id?: string;
  timestamp?: string;
}

export interface WireRateLimitCheckRequest {
  route: string;
  method: string;
  now_ms: number;
  client_ip?: string;
  forwarded_for?: string;
  user_id?: string;
  user_only?: boolean;
  service?: string;
  sink_package?: string;
  request?: WireRequestInfo;
  actor?: WireActorInfo;
  event_id?: string;
  timestamp?: string;
}

export interface RateLimitVerdict {
  action: "allow" | "monitor" | "block";
  rule_id?: string;
  retry_after_secs?: number;
  limit?: number;
  remaining?: number;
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

export interface ZaspWasmExports extends WebAssembly.Exports {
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
  zasp_engine_apply_remote_config_json(
    handle: number,
    jsonPtr: number,
    jsonLen: number,
  ): number;
  zasp_validate_remote_config_json(jsonPtr: number, jsonLen: number): number;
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
  zasp_engine_has_rate_limits(handle: number): number;
  zasp_engine_check_rate_limit_json(handle: number, reqPtr: number, reqLen: number): number;
  zasp_engine_record_attack_wave_hit_json(handle: number, reqPtr: number, reqLen: number): number;
  zasp_engine_has_tenant_idor_rules(handle: number): number;
  zasp_engine_unparseable_sql_count(handle: number): number;
  zasp_engine_check_tenant_idor_json(handle: number, reqPtr: number, reqLen: number): number;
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
