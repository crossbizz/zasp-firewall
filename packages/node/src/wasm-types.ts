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
