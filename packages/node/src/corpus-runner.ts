import fs from "node:fs";
import { buildCoreConfigJson, loadAgentConfigFromEnv } from "./config.js";
import { WasmCoreEngine } from "./wasm.js";

interface McpCaseSpec {
  server_identity: string;
  tool: string;
  role?: string | null;
  risk?: string | null;
  read_only_hint?: boolean | null;
  destructive_hint?: boolean | null;
  open_world_hint?: boolean | null;
  description?: string | null;
  schema_descriptions?: string[];
  arguments?: string | null;
  config?: Record<string, unknown> | null;
}

interface TenantIdorCaseSpec {
  tenant_id: string;
  params?: string[] | null;
  named_params?: Record<string, string> | null;
  protected_tables: Array<{ table: string; tenant_column?: string; schema?: string }>;
  mode?: string | null;
}

interface CorpusCase {
  id: string;
  sink: string;
  dialect?: string | null;
  inputs?: string[];
  payload: string;
  argv?: string[] | null;
  resolved_ip?: string | null;
  resolved_ips?: string[] | null;
  mcp?: McpCaseSpec | null;
  tenant_idor?: TenantIdorCaseSpec | null;
}

interface ParityOutput {
  id: string;
  action: string;
  rule_id: string | null;
  redacted_text: string | null;
}

function buildMcpConfigJson(mcpCfg: Record<string, unknown>): string {
  const base = JSON.parse(
    buildCoreConfigJson({
      ...loadAgentConfigFromEnv(),
      mode: "block",
      disabled: false,
    }),
  ) as Record<string, unknown>;
  base.mcp = mcpCfg;
  return JSON.stringify(base);
}

function buildTenantIdorConfigJson(spec: TenantIdorCaseSpec): string {
  const base = JSON.parse(
    buildCoreConfigJson({
      ...loadAgentConfigFromEnv(),
      mode: "block",
      disabled: false,
    }),
  ) as Record<string, unknown>;
  base.tenant_idor = {
    mode: spec.mode ?? "block",
    protected_tables: spec.protected_tables,
  };
  return JSON.stringify(base);
}

function main(): void {
  const raw = fs.readFileSync(0, "utf8");
  const cases = JSON.parse(raw) as CorpusCase[];
  const engine = new WasmCoreEngine();

  try {
    const out: ParityOutput[] = cases.map((c) => {
      if (c.tenant_idor) {
        const spec = c.tenant_idor;
        const custom = new WasmCoreEngine(buildTenantIdorConfigJson(spec));
        try {
          const verdict = custom.checkTenantIdor({
            sql: c.payload,
            dialect: c.dialect ?? undefined,
            tenant_id: spec.tenant_id,
            params: spec.params ?? undefined,
            named_params: spec.named_params ?? undefined,
            sink_package: "sql",
            sink_operation: "execute",
          });
          return {
            id: c.id,
            action: verdict.action,
            rule_id: verdict.rule_id ?? null,
            redacted_text: verdict.redacted_text ?? null,
          };
        } finally {
          custom.free();
        }
      }
      if (c.sink === "mcp" && c.mcp) {
        const spec = c.mcp;
        const req = {
          server_identity: spec.server_identity,
          tool_name: spec.tool,
          role: spec.role ?? undefined,
          tool_risk: spec.risk ?? undefined,
          read_only_hint: spec.read_only_hint ?? undefined,
          destructive_hint: spec.destructive_hint ?? undefined,
          open_world_hint: spec.open_world_hint ?? undefined,
          tool_description: spec.description ?? undefined,
          schema_descriptions: spec.schema_descriptions ?? [],
          arguments_text: spec.arguments ?? undefined,
          sink_package: "mcp",
          sink_operation: "call_tool",
        };
        let verdict;
        if (spec.config) {
          const custom = new WasmCoreEngine(buildMcpConfigJson(spec.config));
          try {
            verdict = custom.authorizeMcpTool(req);
          } finally {
            custom.free();
          }
        } else {
          verdict = engine.authorizeMcpTool(req);
        }
        return {
          id: c.id,
          action: verdict.action,
          rule_id: verdict.rule_id ?? null,
          redacted_text: verdict.redacted_text ?? null,
        };
      }

      const verdict = engine.check({
        raw_inputs: c.inputs ?? [],
        sink_kind: c.sink,
        dialect: c.dialect ?? undefined,
        payload: c.payload,
        argv: c.argv ?? undefined,
        resolved_ip: c.resolved_ip ?? undefined,
        resolved_ips: c.resolved_ips ?? undefined,
      });
      return {
        id: c.id,
        action: verdict.action,
        rule_id: verdict.rule_id ?? null,
        redacted_text: verdict.redacted_text ?? null,
      };
    });
    process.stdout.write(`${JSON.stringify(out)}\n`);
  } finally {
    engine.free();
  }
}

main();
